#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <commctrl.h>

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

namespace {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using i32 = std::int32_t;
using u64 = std::uint64_t;
using i64 = std::int64_t;

constexpr u32 kMetaMagic = 0xFAB11BAF;
constexpr u32 kMetaVersion = 39;

constexpr u64 kTypesRva = 0x78FFF30;
constexpr u32 kTypesCount = 0x1ED74;
constexpr u64 kFieldOffsetsRva = 0x808CCA0;
constexpr u32 kFieldOffsetsCount = 0x92D9;
constexpr u64 kTypeSizesRva = 0x80D6370;
constexpr u32 kTypeSizesCount = 0x92D9;
constexpr u64 kCodegenModulesRva = 0x7FB9000;
constexpr u32 kCodegenModulesCount = 216;
constexpr u64 kTypeInfoTableRva = 0x86B7F50;
constexpr u64 kMetadataBaseRva = 0x86B7FF8;

constexpr const char* kSecNames[31] = {
	"stringLiterals", "stringLiteralData", "strings", "events", "properties",
	"methods", "parameterDefaultValues", "fieldDefaultValues",
	"fieldAndParameterDefaultValueData", "fieldMarshaledSizes", "parameters",
	"fields", "genericParameters", "genericParameterConstraints",
	"genericContainers", "nestedTypes", "interfaces", "vtableMethods",
	"interfaceOffsets", "typeDefinitions", "images", "assemblies",
	"fieldRefs", "referencedAssemblies", "attributeData",
	"attributeDataRanges", "unresolvedIndirectCallParameterTypes",
	"unresolvedIndirectCallParameterRanges", "windowsRuntimeTypeNames",
	"windowsRuntimeStrings", "exportedTypeDefinitions",
};

std::string narrow(const std::wstring& ws) {
	if (ws.empty()) return {};
	int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), nullptr, 0, nullptr, nullptr);
	std::string out(n, '\0');
	WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), out.data(), n, nullptr, nullptr);
	return out;
}

std::wstring widen(const std::string& s) {
	if (s.empty()) return {};
	int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
	std::wstring out(n, L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n);
	return out;
}

void msgBox(const std::wstring& text, const std::wstring& title = L"dumper", UINT flags = MB_OK | MB_ICONINFORMATION) {
	MessageBoxW(nullptr, text.c_str(), title.c_str(), flags);
}

struct Buf {
	std::string s;
	void reserve(size_t n) { s.reserve(n); }
	void append(const char* p, size_t n) { s.append(p, n); }
	void append(const char* p) { s.append(p); }
	void append(std::string_view sv) { s.append(sv); }
	void push(char c) { s.push_back(c); }
	void appendf(const char* fmt, ...) {
		char tmp[1024];
		va_list ap;
		va_start(ap, fmt);
		int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
		va_end(ap);
		if (n < 0) return;
		if ((size_t)n < sizeof(tmp)) { s.append(tmp, (size_t)n); return; }
		std::string big((size_t)n + 1, '\0');
		va_start(ap, fmt);
		vsnprintf(big.data(), big.size(), fmt, ap);
		va_end(ap);
		s.append(big.c_str(), (size_t)n);
	}
};

struct Section {
	u32 va{};
	u32 vsize{};
	u32 raw{};
	u32 rawSize{};
};

struct PeFile {
	std::vector<u8> data;
	u64 imageBase{};
	u32 sizeOfImage{};
	u32 timeDateStamp{};
	std::vector<Section> sections;

	static PeFile load(const std::wstring& path) {
		PeFile pe;
		std::ifstream f(path, std::ios::binary);
		if (!f) throw std::runtime_error("failed to open " + narrow(path));
		f.seekg(0, std::ios::end);
		size_t sz = (size_t)f.tellg();
		f.seekg(0, std::ios::beg);
		pe.data.resize(sz);
		if (sz && !f.read((char*)pe.data.data(), sz)) throw std::runtime_error("failed to read " + narrow(path));
		if (sz < 0x40 || pe.data[0] != 'M' || pe.data[1] != 'Z') throw std::runtime_error("not a PE file");
		u32 eLfanew = pe.rd<u32>(0x3C);
		if (eLfanew + 0x100 > sz) throw std::runtime_error("bad PE header");
		if (pe.data[eLfanew] != 'P' || pe.data[eLfanew + 1] != 'E') throw std::runtime_error("bad PE signature");
		u32 coff = eLfanew + 4;
		u16 numSections = pe.rd<u16>(coff + 2);
		pe.timeDateStamp = pe.rd<u32>(coff + 4);
		u16 optSize = pe.rd<u16>(coff + 16);
		u32 opt = coff + 20;
		u16 magic = pe.rd<u16>(opt);
		if (magic == 0x20B) {
			pe.imageBase = pe.rd<u64>(opt + 24);
		} else if (magic == 0x10B) {
			pe.imageBase = pe.rd<u32>(opt + 28);
		} else {
			throw std::runtime_error("unsupported PE magic");
		}
		pe.sizeOfImage = pe.rd<u32>(opt + 56);
		u32 secOff = opt + optSize;
		pe.sections.reserve(numSections);
		for (u16 i = 0; i < numSections; ++i) {
			u32 o = secOff + i * 40;
			Section s{};
			s.vsize = pe.rd<u32>(o + 8);
			s.va = pe.rd<u32>(o + 12);
			s.rawSize = pe.rd<u32>(o + 16);
			s.raw = pe.rd<u32>(o + 20);
			pe.sections.push_back(s);
		}
		std::sort(pe.sections.begin(), pe.sections.end(), [](const Section& a, const Section& b) { return a.va < b.va; });
		return pe;
	}

	template<typename T>
	T rd(size_t off) const {
		if (off + sizeof(T) > data.size()) throw std::runtime_error("read out of range");
		T v{};
		std::memcpy(&v, data.data() + off, sizeof(T));
		return v;
	}

	size_t rvaToOff(u64 rva) const {
		for (const auto& s : sections) {
			u32 span = std::max(s.vsize, s.rawSize);
			if (rva >= s.va && rva < (u64)s.va + span) return (size_t)s.raw + (size_t)(rva - s.va);
		}
		throw std::runtime_error("RVA not in section");
	}

	bool validVa(u64 va) const { return va >= imageBase && va < imageBase + sizeOfImage; }

	u8 u8At(u64 rva) const { return rd<u8>(rvaToOff(rva)); }
	u16 u16At(u64 rva) const { return rd<u16>(rvaToOff(rva)); }
	u32 u32At(u64 rva) const { return rd<u32>(rvaToOff(rva)); }
	i32 i32At(u64 rva) const { return rd<i32>(rvaToOff(rva)); }
	u64 u64At(u64 rva) const { return rd<u64>(rvaToOff(rva)); }

	std::string cstr(u64 rva) const {
		size_t o = rvaToOff(rva);
		size_t e = o;
		while (e < data.size() && data[e]) ++e;
		return std::string((const char*)data.data() + o, e - o);
	}
};

struct MetaSection {
	std::string name;
	u32 off{};
	u32 size{};
	u32 count{};
};

struct ImageDef {
	u32 idx{};
	std::string name;
	u32 nameIndex{};
	i32 assemblyIndex{};
	u16 typeStart{};
	u16 typeCount{};
};

struct TypeDef {
	u32 idx{};
	u32 nameIndex{};
	u32 namespaceIndex{};
	u32 byvalTypeIndex{};
	u32 declaringTypeIndex{};
	u32 parentIndex{};
	i32 genericContainerIndex{};
	u32 flags{};
	i32 fieldStart{};
	i32 methodStart{};
	i32 eventStart{};
	i32 propertyStart{};
	i32 nestedTypesStart{};
	i32 interfacesStart{};
	i32 vtableStart{};
	i32 interfaceOffsetsStart{};
	u16 methodCount{};
	u16 propertyCount{};
	u16 fieldCount{};
	u16 eventCount{};
	u16 nestedTypeCount{};
	u16 vtableCount{};
	u16 interfacesCount{};
	u16 interfaceOffsetsCount{};
	u32 bitfield{};
	u32 token{};
	std::string name;
	std::string ns;
};

struct MethodDef {
	u32 idx{};
	u32 nameIndex{};
	u32 declaringType{};
	u32 returnType{};
	u32 returnParameterToken{};
	i32 parameterStart{};
	i32 genericContainerIndex{};
	u32 token{};
	u16 flags{};
	u16 iflags{};
	u16 slot{};
	u16 parameterCount{};
	std::string name;
};

struct FieldDef {
	u32 idx{};
	u32 nameIndex{};
	u32 typeIndex{};
	u32 token{};
	std::string name;
};

struct ParamDef {
	u32 idx{};
	u32 nameIndex{};
	u32 token{};
	u32 typeIndex{};
	std::string name;
};

struct Metadata {
	std::vector<u8> b;
	u32 magic{};
	u32 version{};
	std::vector<MetaSection> sections;
	std::unordered_map<std::string, size_t> secByName;
	std::unordered_map<u32, std::string> strCache;

	static Metadata load(const std::wstring& path) {
		Metadata m;
		std::ifstream f(path, std::ios::binary);
		if (!f) throw std::runtime_error("failed to open " + narrow(path));
		f.seekg(0, std::ios::end);
		size_t sz = (size_t)f.tellg();
		f.seekg(0, std::ios::beg);
		m.b.resize(sz);
		if (sz && !f.read((char*)m.b.data(), sz)) throw std::runtime_error("failed to read " + narrow(path));
		if (sz < 8 + 31 * 12) throw std::runtime_error("metadata too small");
		m.magic = m.rd<u32>(0);
		m.version = m.rd<u32>(4);
		if (m.magic != kMetaMagic) throw std::runtime_error("metadata magic mismatch (encrypted metadata not supported)");
		if (m.version != kMetaVersion) throw std::runtime_error("unsupported metadata version");
		m.sections.reserve(31);
		for (u32 i = 0; i < 31; ++i) {
			u32 o = 8 + i * 12;
			MetaSection s{};
			s.name = kSecNames[i];
			s.off = m.rd<u32>(o);
			s.size = m.rd<u32>(o + 4);
			s.count = m.rd<u32>(o + 8);
			m.secByName[s.name] = m.sections.size();
			m.sections.push_back(s);
		}
		return m;
	}

	template<typename T>
	T rd(size_t off) const {
		if (off + sizeof(T) > b.size()) throw std::runtime_error("metadata read out of range");
		T v{};
		std::memcpy(&v, b.data() + off, sizeof(T));
		return v;
	}

	const MetaSection& sec(const std::string& name) const {
		auto it = secByName.find(name);
		if (it == secByName.end()) throw std::runtime_error("missing section " + name);
		return sections[it->second];
	}

	std::string cstr(u32 idx) {
		auto it = strCache.find(idx);
		if (it != strCache.end()) return it->second;
		const auto& s = sec("strings");
		size_t o = (size_t)s.off + idx;
		size_t e = o;
		while (e < b.size() && b[e]) ++e;
		std::string v((const char*)b.data() + o, e - o);
		strCache.emplace(idx, v);
		return v;
	}

	std::vector<ImageDef> parseImages() {
		const auto& s = sec("images");
		std::vector<ImageDef> out;
		out.reserve(s.count);
		for (u32 i = 0; i < s.count; ++i) {
			u32 o = s.off + i * 36;
			ImageDef d{};
			d.idx = i;
			d.nameIndex = rd<u32>(o);
			d.assemblyIndex = rd<i32>(o + 4);
			d.typeStart = rd<u16>(o + 8);
			d.typeCount = rd<u16>(o + 10);
			d.name = cstr(d.nameIndex);
			out.push_back(std::move(d));
		}
		return out;
	}

	std::vector<TypeDef> parseTypes() {
		const auto& s = sec("typeDefinitions");
		std::vector<TypeDef> out;
		out.reserve(s.count);
		for (u32 i = 0; i < s.count; ++i) {
			u32 o = s.off + i * 82;
			TypeDef t{};
			t.idx = i;
			t.nameIndex = rd<u32>(o + 0x00);
			t.namespaceIndex = rd<u32>(o + 0x04);
			t.byvalTypeIndex = rd<u32>(o + 0x08);
			t.declaringTypeIndex = rd<u32>(o + 0x0C);
			t.parentIndex = rd<u32>(o + 0x10);
			u16 g = rd<u16>(o + 0x14);
			t.genericContainerIndex = (g == 0xFFFF) ? -1 : (i32)g;
			t.flags = rd<u32>(o + 0x16);
			t.fieldStart = rd<i32>(o + 0x1A);
			t.methodStart = rd<i32>(o + 0x1E);
			t.eventStart = rd<i32>(o + 0x22);
			t.propertyStart = rd<i32>(o + 0x26);
			t.nestedTypesStart = rd<i32>(o + 0x2A);
			t.interfacesStart = rd<i32>(o + 0x2E);
			t.vtableStart = rd<i32>(o + 0x32);
			t.interfaceOffsetsStart = rd<i32>(o + 0x36);
			t.methodCount = rd<u16>(o + 0x3A);
			t.propertyCount = rd<u16>(o + 0x3C);
			t.fieldCount = rd<u16>(o + 0x3E);
			t.eventCount = rd<u16>(o + 0x40);
			t.nestedTypeCount = rd<u16>(o + 0x42);
			t.vtableCount = rd<u16>(o + 0x44);
			t.interfacesCount = rd<u16>(o + 0x46);
			t.interfaceOffsetsCount = rd<u16>(o + 0x48);
			t.bitfield = rd<u32>(o + 0x4A);
			t.token = rd<u32>(o + 0x4E);
			t.name = cstr(t.nameIndex);
			t.ns = cstr(t.namespaceIndex);
			out.push_back(std::move(t));
		}
		return out;
	}

	std::vector<MethodDef> parseMethods() {
		const auto& s = sec("methods");
		u32 typeCount = sec("typeDefinitions").count;
		u32 gcCount = sec("genericContainers").count;
		u32 tsz = typeCount < 0xFFFF ? 2 : 4;
		u32 gcsz = gcCount < 0xFFFF ? 2 : 4;
		u32 recSize = 4 + tsz + 4 + 4 + 4 + gcsz + 4 + 2 + 2 + 2 + 2;
		std::vector<MethodDef> out;
		out.reserve(s.count);
		for (u32 i = 0; i < s.count; ++i) {
			u32 o = s.off + i * recSize;
			u32 p = o;
			MethodDef m{};
			m.idx = i;
			m.nameIndex = rd<u32>(p); p += 4;
			m.declaringType = (tsz == 2) ? rd<u16>(p) : rd<u32>(p); p += tsz;
			m.returnType = rd<u32>(p); p += 4;
			m.returnParameterToken = rd<u32>(p); p += 4;
			m.parameterStart = rd<i32>(p); p += 4;
			u32 g = (gcsz == 2) ? rd<u16>(p) : rd<u32>(p); p += gcsz;
			m.genericContainerIndex = (g == ((gcsz == 2) ? 0xFFFFu : 0xFFFFFFFFu)) ? -1 : (i32)g;
			m.token = rd<u32>(p); p += 4;
			m.flags = rd<u16>(p); p += 2;
			m.iflags = rd<u16>(p); p += 2;
			m.slot = rd<u16>(p); p += 2;
			m.parameterCount = rd<u16>(p); p += 2;
			m.name = cstr(m.nameIndex);
			out.push_back(std::move(m));
		}
		return out;
	}

	std::vector<FieldDef> parseFields() {
		const auto& s = sec("fields");
		std::vector<FieldDef> out;
		out.reserve(s.count);
		for (u32 i = 0; i < s.count; ++i) {
			u32 o = s.off + i * 12;
			FieldDef f{};
			f.idx = i;
			f.nameIndex = rd<u32>(o);
			f.typeIndex = rd<u32>(o + 4);
			f.token = rd<u32>(o + 8);
			f.name = cstr(f.nameIndex);
			out.push_back(std::move(f));
		}
		return out;
	}

	std::vector<ParamDef> parseParams() {
		const auto& s = sec("parameters");
		std::vector<ParamDef> out;
		out.reserve(s.count);
		for (u32 i = 0; i < s.count; ++i) {
			u32 o = s.off + i * 12;
			ParamDef p{};
			p.idx = i;
			p.nameIndex = rd<u32>(o);
			p.token = rd<u32>(o + 4);
			p.typeIndex = rd<u32>(o + 8);
			p.name = cstr(p.nameIndex);
			out.push_back(std::move(p));
		}
		return out;
	}
};

struct TypeInfo {
	u64 ptr{};
	u64 data{};
	u32 bits{};
	u16 attrs{};
	u8 type{};
};

struct ModuleInfo {
	u32 count{};
	u64 ptr{};
};

struct GameAssembly {
	PeFile pe;
	std::vector<u64> typePtrs;
	std::unordered_map<std::string, ModuleInfo> modules;
	std::unordered_map<u64, TypeInfo> infoByPtr;

	static GameAssembly load(const std::wstring& path) {
		GameAssembly ga;
		ga.pe = PeFile::load(path);
		ga.typePtrs.resize(kTypesCount);
		for (u32 i = 0; i < kTypesCount; ++i) ga.typePtrs[i] = ga.pe.u64At(kTypesRva + (u64)i * 8);
		for (u32 i = 0; i < kCodegenModulesCount; ++i) {
			u64 mp = ga.pe.u64At(kCodegenModulesRva + (u64)i * 8);
			if (!ga.pe.validVa(mp)) continue;
			u64 rva = mp - ga.pe.imageBase;
			u64 namePtr = ga.pe.u64At(rva);
			if (!ga.pe.validVa(namePtr)) continue;
			std::string name = ga.pe.cstr(namePtr - ga.pe.imageBase);
			ModuleInfo mi{};
			mi.count = ga.pe.u32At(rva + 8);
			mi.ptr = ga.pe.u64At(rva + 0x10);
			ga.modules.emplace(std::move(name), mi);
		}
		return ga;
	}

	TypeInfo typeInfoFromPtr(u64 ptr) {
		auto it = infoByPtr.find(ptr);
		if (it != infoByPtr.end()) return it->second;
		u64 rva = ptr - pe.imageBase;
		u64 data = pe.u64At(rva);
		u32 bits = pe.u32At(rva + 8);
		TypeInfo ti{};
		ti.ptr = ptr;
		ti.data = data;
		ti.bits = bits;
		ti.attrs = (u16)(bits & 0xFFFF);
		ti.type = (u8)((bits >> 16) & 0xFF);
		infoByPtr.emplace(ptr, ti);
		return ti;
	}

	TypeInfo typeInfo(u32 index) { return typeInfoFromPtr(typePtrs[index]); }

	i32 typeDefIndex(const TypeInfo& ti) {
		u8 t = ti.type;
		if (t == 0x11 || t == 0x12 || t == 0x55) return (i32)ti.data;
		if (t == 0x15) {
			u64 gc = ti.data - pe.imageBase;
			u64 gtype = pe.u64At(gc);
			TypeInfo gi = typeInfoFromPtr(gtype);
			if (gi.type == 0x11 || gi.type == 0x12 || gi.type == 0x55) return (i32)gi.data;
		}
		return -1;
	}

	std::vector<i32> fieldOffsets(u32 tdi, u16 count) {
		std::vector<i32> out(count, -1);
		if (count == 0) return out;
		u64 ptr = pe.u64At(kFieldOffsetsRva + (u64)tdi * 8);
		if (!pe.validVa(ptr)) return out;
		u64 rva = ptr - pe.imageBase;
		for (u16 i = 0; i < count; ++i) out[i] = pe.i32At(rva + (u64)i * 4);
		return out;
	}

	i64 methodRva(const std::string& imageName, u32 token) {
		auto it = modules.find(imageName);
		if (it == modules.end()) return -1;
		const auto& mod = it->second;
		u32 idx = (token & 0xFFFFFF) - 1;
		if (idx >= mod.count || !pe.validVa(mod.ptr)) return -1;
		u64 p = pe.u64At(mod.ptr - pe.imageBase + (u64)idx * 8);
		if (!pe.validVa(p)) return -1;
		return (i64)(p - pe.imageBase);
	}
};

struct Resolver {
	GameAssembly& ga;
	Metadata& meta;
	std::vector<TypeDef> types;
	std::unordered_map<u32, std::string> typeNameCache;
	std::unordered_map<u64, std::string> ptrNameCache;
	std::unordered_map<u32, std::string> tdFullCache;
	std::unordered_map<u32, std::string> tdDeclCache;
	std::unordered_map<u32, std::string> tdNsCache;
	std::unordered_map<u32, int> tdBaseCache;
	std::unordered_map<u32, std::string> baseNameCache;

	Resolver(GameAssembly& g, Metadata& m) : ga(g), meta(m) {
		types = meta.parseTypes();
	}

	const char* primitive(u8 t) {
		switch (t) {
		case 0x01: return "System.Void";
		case 0x02: return "System.Boolean";
		case 0x03: return "System.Char";
		case 0x04: return "System.SByte";
		case 0x05: return "System.Byte";
		case 0x06: return "System.Int16";
		case 0x07: return "System.UInt16";
		case 0x08: return "System.Int32";
		case 0x09: return "System.UInt32";
		case 0x0A: return "System.Int64";
		case 0x0B: return "System.UInt64";
		case 0x0C: return "System.Single";
		case 0x0D: return "System.Double";
		case 0x0E: return "System.String";
		case 0x18: return "System.IntPtr";
		case 0x19: return "System.UIntPtr";
		case 0x1C: return "System.Object";
		default: return nullptr;
		}
	}

	std::string typeName(u32 index) {
		auto it = typeNameCache.find(index);
		if (it != typeNameCache.end()) return it->second;
		std::string v = typeNamePtr(ga.typePtrs[index]);
		typeNameCache.emplace(index, v);
		return v;
	}

	std::string typeNamePtr(u64 ptr) {
		auto it = ptrNameCache.find(ptr);
		if (it != ptrNameCache.end()) return it->second;
		TypeInfo ti = ga.typeInfoFromPtr(ptr);
		std::string v = resolveType(ti);
		ptrNameCache.emplace(ptr, v);
		return v;
	}

	std::string resolveType(const TypeInfo& ti) {
		u8 t = ti.type;
		if (const char* p = primitive(t)) return p;
		if (t == 0x11 || t == 0x12 || t == 0x55) return tdFullName((u32)ti.data);
		if (t == 0x13) return "!"+std::to_string(ti.data);
		if (t == 0x1E) return "!!"+std::to_string(ti.data);
		if (t == 0x1D) return typeNamePtr(ti.data) + "[]";
		if (t == 0x0F) return typeNamePtr(ti.data) + "*";
		if (t == 0x10) return typeNamePtr(ti.data);
		if (t == 0x14) {
			u64 arr = ti.data - ga.pe.imageBase;
			u64 etype = ga.pe.u64At(arr);
			u8 rank = ga.pe.u8At(arr + 8);
			std::string out = typeNamePtr(etype);
			out.push_back('[');
			for (u8 i = 1; i < rank; ++i) out.push_back(',');
			out.push_back(']');
			return out;
		}
		if (t == 0x15) {
			u64 gc = ti.data - ga.pe.imageBase;
			u64 gtypePtr = ga.pe.u64At(gc);
			std::string gname = typeNamePtr(gtypePtr);
			u64 classInst = ga.pe.u64At(gc + 8);
			if (!classInst) return gname;
			u64 ci = classInst - ga.pe.imageBase;
			u32 argc = ga.pe.u32At(ci);
			u64 argv = ga.pe.u64At(ci + 8);
			gname.push_back('<');
			for (u32 i = 0; i < argc; ++i) {
				if (i) gname.append(", ");
				u64 ap = ga.pe.u64At(argv - ga.pe.imageBase + (u64)i * 8);
				gname.append(typeNamePtr(ap));
			}
			gname.push_back('>');
			return gname;
		}
		if (t == 0x1B || t == 0x21) return "System.IntPtr";
		if (t == 0xFF) return typeName((u32)ti.data);
		if (t == 0x1F || t == 0x20) {
			try { return typeNamePtr(ti.data); } catch (...) {}
			char buf[32]; snprintf(buf, sizeof(buf), "<type-kind:%u>", (unsigned)t); return buf;
		}
		char buf[32]; snprintf(buf, sizeof(buf), "<type-kind:%u>", (unsigned)t); return buf;
	}

	std::string tdFullName(u32 tdi) {
		auto it = tdFullCache.find(tdi);
		if (it != tdFullCache.end()) return it->second;
		const auto& t = types[tdi];
		std::string v;
		if (t.declaringTypeIndex != 0xFFFFFFFFu) {
			TypeInfo info = ga.typeInfo(t.declaringTypeIndex);
			i32 parent = ga.typeDefIndex(info);
			if (parent >= 0) v = tdFullName((u32)parent) + "." + t.name;
			else v = typeNamePtr(info.ptr) + "." + t.name;
		} else {
			v = t.ns.empty() ? t.name : (t.ns + "." + t.name);
		}
		tdFullCache.emplace(tdi, v);
		return v;
	}

	std::string tdDeclName(u32 tdi) {
		auto it = tdDeclCache.find(tdi);
		if (it != tdDeclCache.end()) return it->second;
		const auto& t = types[tdi];
		std::string v;
		if (t.declaringTypeIndex != 0xFFFFFFFFu) {
			TypeInfo info = ga.typeInfo(t.declaringTypeIndex);
			i32 parent = ga.typeDefIndex(info);
			if (parent >= 0) v = tdDeclName((u32)parent) + "." + t.name;
			else {
				std::string pname = typeNamePtr(info.ptr);
				size_t dot = pname.rfind('.');
				v = (dot == std::string::npos ? pname : pname.substr(dot + 1)) + "." + t.name;
			}
		} else {
			v = t.name;
		}
		tdDeclCache.emplace(tdi, v);
		return v;
	}

	std::string tdNamespace(u32 tdi) {
		auto it = tdNsCache.find(tdi);
		if (it != tdNsCache.end()) return it->second;
		const auto& t = types[tdi];
		std::string v;
		if (t.declaringTypeIndex != 0xFFFFFFFFu) {
			TypeInfo info = ga.typeInfo(t.declaringTypeIndex);
			i32 parent = ga.typeDefIndex(info);
			if (parent >= 0) v = tdNamespace((u32)parent);
			else {
				std::string pname = typeNamePtr(info.ptr);
				size_t dot = pname.rfind('.');
				v = (dot == std::string::npos) ? std::string() : pname.substr(0, dot);
			}
		} else {
			v = t.ns;
		}
		tdNsCache.emplace(tdi, v);
		return v;
	}

	const std::string* tdBaseName(u32 tdi) {
		auto it = tdBaseCache.find(tdi);
		if (it != tdBaseCache.end()) {
			if (it->second < 0) return nullptr;
			return &baseNameCache[tdi];
		}
		const auto& t = types[tdi];
		std::string v;
		bool has = false;
		if (!(t.bitfield & 1) && !(t.flags & 0x20) && t.parentIndex != 0xFFFFFFFFu) {
			TypeInfo info = ga.typeInfo(t.parentIndex);
			i32 ptdi = ga.typeDefIndex(info);
			v = (ptdi >= 0) ? tdFullName((u32)ptdi) : typeName(t.parentIndex);
			if (v != "System.Object") has = true;
		}
		if (has) { tdBaseCache[tdi] = 1; baseNameCache[tdi] = v; return &baseNameCache[tdi]; }
		tdBaseCache[tdi] = -1;
		return nullptr;
	}
};

const char* accessStr(u16 attrs) {
	switch (attrs & 7) {
	case 1: return "private ";
	case 2: return "private protected ";
	case 3: return "internal ";
	case 4: return "protected ";
	case 5: return "protected internal ";
	case 6: return "public ";
	default: return "";
	}
}

void appendFieldMods(Buf& out, u16 attrs) {
	out.append(accessStr(attrs));
	if (attrs & 0x10) out.append("static ");
	if (attrs & 0x20) out.append("readonly ");
	if (attrs & 0x40) out.append("const ");
}

void appendMethodMods(Buf& out, u16 flags) {
	out.append(accessStr(flags));
	if (flags & 0x10) out.append("static ");
	if (flags & 0x400) out.append("abstract ");
	else if (flags & 0x40) out.append("virtual ");
}

std::string hexU(u64 v) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%llX", (unsigned long long)v);
	return buf;
}

std::wstring joinPath(const std::wstring& a, const std::wstring& b);
std::wstring dirnameOf(const std::wstring& p);

void buildDump(GameAssembly& ga, Metadata& meta, const std::wstring& outPath) {
	Resolver r(ga, meta);
	auto fields = meta.parseFields();
	auto methods = meta.parseMethods();
	auto params = meta.parseParams();
	auto images = meta.parseImages();

	if (r.types.size() != kFieldOffsetsCount || r.types.size() != kTypeSizesCount)
		throw std::runtime_error("type count mismatch for this build");

	std::vector<int> imgOf(r.types.size(), -1);
	for (const auto& im : images) {
		for (u32 t = im.typeStart; t < (u32)im.typeStart + im.typeCount && t < imgOf.size(); ++t) imgOf[t] = (int)im.idx;
	}
	for (size_t i = 0; i < imgOf.size(); ++i) {
		if (imgOf[i] < 0) throw std::runtime_error("type without image");
		if (ga.modules.find(images[imgOf[i]].name) == ga.modules.end()) throw std::runtime_error("missing codegen module for " + images[imgOf[i]].name);
	}

	Buf out;
	out.reserve(72 * 1024 * 1024);
	Buf rvaOut;
	rvaOut.reserve(16 * 1024 * 1024);

	out.append("// ROBRUNDumper - 3ia4\n");
	out.appendf("// Metadata version: %u\n", (unsigned)meta.version);
	out.appendf("// ImageBase: 0x%llX  TimeDateStamp: 0x%X  SizeOfImage: 0x%X\n",
		(unsigned long long)ga.pe.imageBase, (unsigned)ga.pe.timeDateStamp, (unsigned)ga.pe.sizeOfImage);
	out.appendf("// IL2CPP type-info table RVA: 0x%llX  Metadata base RVA: 0x%llX\n\n",
		(unsigned long long)kTypeInfoTableRva, (unsigned long long)kMetadataBaseRva);

	for (const auto& im : images) {
		out.appendf("// Image %u: %s - TypeDefIndex %u (%u types)\n",
			(unsigned)im.idx, im.name.c_str(), (unsigned)im.typeStart, (unsigned)im.typeCount);
	}
	out.append("\n");

	for (u32 tdi = 0; tdi < (u32)r.types.size(); ++tdi) {
		const auto& t = r.types[tdi];
		out.append("// Namespace: "); out.append(r.tdNamespace(tdi)); out.push('\n');
		out.append("// Image: "); out.append(images[imgOf[tdi]].name); out.push('\n');
		out.append((t.bitfield & 1) ? "struct " : "class ");
		out.append(r.tdDeclName(tdi));
		if (const std::string* base = r.tdBaseName(tdi)) { out.append(" : "); out.append(*base); }
		out.appendf(" // TypeDefIndex: %u", (unsigned)tdi);
		if (t.genericContainerIndex >= 0) out.appendf(" GenericContainer: %d", (int)t.genericContainerIndex);
		out.append("\n{\n");

		if (t.fieldCount > 0) {
			out.append("\t// Fields\n");
			auto offs = ga.fieldOffsets(tdi, t.fieldCount);
			for (u16 j = 0; j < t.fieldCount; ++j) {
				const auto& f = fields[t.fieldStart + j];
				TypeInfo ti = ga.typeInfo(f.typeIndex);
				out.push('\t');
				appendFieldMods(out, ti.attrs);
				out.append(r.typeName(f.typeIndex));
				out.push(' ');
				out.append(f.name);
				out.append("; // ");
				i32 off = offs[j];
				if (off < 0 || (ti.attrs & 0x40) || t.genericContainerIndex >= 0) {
					out.append("offset unresolved");
				} else if (ti.attrs & 0x10) {
					out.appendf("static +0x%X", (unsigned)off);
				} else {
					out.appendf("0x%X", (unsigned)off);
				}
				out.appendf(" Token: 0x%X\n", (unsigned)f.token);
			}
		}

		struct PropEntry { bool hasGet = false; bool hasSet = false; u32 getRet = 0; u32 setParamType = 0; };
		std::vector<std::pair<std::string, PropEntry>> propList;
		std::unordered_map<std::string, size_t> propIndex;
		for (u32 mi = t.methodStart; mi < (u32)t.methodStart + t.methodCount; ++mi) {
			const auto& md = methods[mi];
			const std::string& nm = md.name;
			if (nm.size() > 4 && nm.compare(0, 4, "get_") == 0 && md.parameterCount == 0) {
				std::string pn = nm.substr(4);
				auto [it, ins] = propIndex.emplace(pn, propList.size());
				if (ins) propList.push_back({pn, {}});
				auto& e = propList[it->second].second;
				e.hasGet = true; e.getRet = md.returnType;
			} else if (nm.size() > 4 && nm.compare(0, 4, "set_") == 0 && md.parameterCount == 1) {
				std::string pn = nm.substr(4);
				auto [it, ins] = propIndex.emplace(pn, propList.size());
				if (ins) propList.push_back({pn, {}});
				auto& e = propList[it->second].second;
				e.hasSet = true;
				const auto& p = params[md.parameterStart + md.parameterCount - 1];
				e.setParamType = p.typeIndex;
			}
		}
		if (!propList.empty()) {
			std::sort(propList.begin(), propList.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
			out.append("\n\t// Properties (derived from accessors)\n");
			for (const auto& [pn, e] : propList) {
				std::string typ = e.hasGet ? r.typeName(e.getRet) : r.typeName(e.setParamType);
				out.push('\t'); out.append(typ); out.push(' '); out.append(pn);
				if (e.hasGet && e.hasSet) out.append(" { get; set; }\n");
				else if (e.hasGet) out.append(" { get; }\n");
				else out.append(" { set; }\n");
			}
		}

		if (t.methodCount > 0) {
			out.append("\n\t// Methods\n\n");
			const std::string& imageName = images[imgOf[tdi]].name;
			for (u16 k = 0; k < t.methodCount; ++k) {
				const auto& md = methods[t.methodStart + k];
				i64 rva = ga.methodRva(imageName, md.token);
				std::string rvaS = "-1", offS = "-1", vaS = "-1";
				if (rva >= 0) {
					rvaS = "0x" + hexU((u64)rva);
					offS = "0x" + hexU((u64)ga.pe.rvaToOff((u64)rva));
					vaS = "0x" + hexU(ga.pe.imageBase + (u64)rva);
				}
				out.appendf("\t// RVA: %s Offset: %s VA: %s Token: 0x%X", rvaS.c_str(), offS.c_str(), vaS.c_str(), (unsigned)md.token);
				if (md.slot != 0xFFFF) out.appendf(" Slot: %u", (unsigned)md.slot);
				out.push('\n');
				out.push('\t');
				appendMethodMods(out, md.flags);
				out.append(r.typeName(md.returnType));
				out.push(' ');
				out.append(md.name);
				out.push('(');
				std::string sig;
				sig.reserve(128);
				sig.append(r.tdFullName(tdi));
				sig.append("::");
				sig.append(md.name);
				sig.push_back('(');
				for (u16 j = 0; j < md.parameterCount; ++j) {
					if (j) out.append(", ");
					const auto& p = params[md.parameterStart + j];
					std::string ptype = r.typeName(p.typeIndex);
					std::string pname = p.name.empty() ? ("arg" + std::to_string(j)) : p.name;
					out.append(ptype);
					out.push(' ');
					out.append(pname);
					if (j) sig.append(", ");
					sig.append(ptype);
				}
				sig.push_back(')');
				out.append(") { }\n");
				rvaOut.append(rvaS);
				rvaOut.push('\t');
				rvaOut.append(sig);
				rvaOut.append("\tToken: 0x");
				rvaOut.appendf("%X\n", (unsigned)md.token);
				if (k + 1 != t.methodCount) out.push('\n');
			}
		}

		out.append("}\n\n");
	}

	if (out.s.size() >= 2 && out.s[out.s.size() - 2] == '\n' && out.s[out.s.size() - 1] == '\n') {
		out.s.pop_back();
	}

	std::wstring outDir = dirnameOf(outPath);

	FILE* f = nullptr;
	_wfopen_s(&f, outPath.c_str(), L"wb");
	if (!f) throw std::runtime_error("failed to write output");
	size_t written = fwrite(out.s.data(), 1, out.s.size(), f);
	fclose(f);
	if (written != out.s.size()) throw std::runtime_error("failed to write output");

	std::wstring rvaPath = joinPath(outDir, L"rvas.cs");
	f = nullptr;
	_wfopen_s(&f, rvaPath.c_str(), L"wb");
	if (f) {
		fwrite(rvaOut.s.data(), 1, rvaOut.s.size(), f);
		fclose(f);
	}

	Buf offOut;
	offOut.reserve(4096);
	offOut.appendf("ImageBase: 0x%llX\n", (unsigned long long)ga.pe.imageBase);
	offOut.appendf("SizeOfImage: 0x%X\n", (unsigned)ga.pe.sizeOfImage);
	offOut.appendf("TimeDateStamp: 0x%X\n", (unsigned)ga.pe.timeDateStamp);
	offOut.appendf("MetadataVersion: %u\n", (unsigned)meta.version);
	offOut.appendf("TypeInfoTableRva: 0x%llX\n", (unsigned long long)kTypeInfoTableRva);
	offOut.appendf("MetadataBaseRva: 0x%llX\n", (unsigned long long)kMetadataBaseRva);
	offOut.appendf("TypesRva: 0x%llX\n", (unsigned long long)kTypesRva);
	offOut.appendf("TypesCount: %u\n", (unsigned)kTypesCount);
	offOut.appendf("FieldOffsetsRva: 0x%llX\n", (unsigned long long)kFieldOffsetsRva);
	offOut.appendf("FieldOffsetsCount: %u\n", (unsigned)kFieldOffsetsCount);
	offOut.appendf("TypeSizesRva: 0x%llX\n", (unsigned long long)kTypeSizesRva);
	offOut.appendf("TypeSizesCount: %u\n", (unsigned)kTypeSizesCount);
	offOut.appendf("CodegenModulesRva: 0x%llX\n", (unsigned long long)kCodegenModulesRva);
	offOut.appendf("CodegenModulesCount: %u\n", (unsigned)kCodegenModulesCount);

	std::wstring offPath = joinPath(outDir, L"offsets.cs");
	f = nullptr;
	_wfopen_s(&f, offPath.c_str(), L"wb");
	if (f) {
		fwrite(offOut.s.data(), 1, offOut.s.size(), f);
		fclose(f);
	}
}

std::wstring pickFolder() {
	std::wstring result;
	HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
	bool needUninit = SUCCEEDED(hr);
	IFileOpenDialog* dlg = nullptr;
	hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
	if (SUCCEEDED(hr)) {
		DWORD opts = 0;
		if (SUCCEEDED(dlg->GetOptions(&opts))) dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
		dlg->SetTitle(L"Select game folder");
		if (SUCCEEDED(dlg->Show(nullptr))) {
			IShellItem* item = nullptr;
			if (SUCCEEDED(dlg->GetResult(&item))) {
				PWSTR path = nullptr;
				if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
					result = path;
					CoTaskMemFree(path);
				}
				item->Release();
			}
		}
		dlg->Release();
	}
	if (needUninit) CoUninitialize();
	return result;
}

bool fileExists(const std::wstring& p) {
	DWORD a = GetFileAttributesW(p.c_str());
	return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool dirExists(const std::wstring& p) {
	DWORD a = GetFileAttributesW(p.c_str());
	return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
	if (a.empty()) return b;
	if (a.back() == L'\\' || a.back() == L'/') return a + b;
	return a + L"\\" + b;
}

std::wstring dirnameOf(const std::wstring& p) {
	size_t pos = p.find_last_of(L"\\/");
	return pos == std::wstring::npos ? L"." : p.substr(0, pos);
}

std::wstring findMetadata(const std::wstring& root) {
	WIN32_FIND_DATAW fd{};
	HANDLE h = FindFirstFileW(joinPath(root, L"*_Data").c_str(), &fd);
	if (h != INVALID_HANDLE_VALUE) {
		do {
			if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && fd.cFileName[0] != L'.') {
				std::wstring cand = joinPath(root, fd.cFileName);
				cand = joinPath(cand, L"il2cpp_data\\Metadata\\global-metadata.dat");
				if (fileExists(cand)) { FindClose(h); return cand; }
			}
		} while (FindNextFileW(h, &fd));
		FindClose(h);
	}
	return {};
}

bool shouldSkipDir(const std::wstring& name) {
	if (name == L"." || name == L"..") return true;
	if (_wcsicmp(name.c_str(), L"$Recycle.Bin") == 0) return true;
	if (_wcsicmp(name.c_str(), L"System Volume Information") == 0) return true;
	if (_wcsicmp(name.c_str(), L"Windows") == 0) return true;
	if (_wcsicmp(name.c_str(), L"ProgramData") == 0) return true;
	if (_wcsicmp(name.c_str(), L"AppData") == 0) return true;
	return false;
}

std::wstring scanDirForGame(const std::wstring& dir, int depth, int maxDepth) {
	if (depth > maxDepth) return {};

	std::wstring asmPath = joinPath(dir, L"GameAssembly.dll");
	if (fileExists(asmPath)) {
		std::wstring meta = findMetadata(dir);
		if (!meta.empty()) return dir;
	}

	WIN32_FIND_DATAW fd{};
	HANDLE h = FindFirstFileW(joinPath(dir, L"*").c_str(), &fd);
	if (h == INVALID_HANDLE_VALUE) return {};
	do {
		if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
		std::wstring name = fd.cFileName;
		if (shouldSkipDir(name)) continue;
		std::wstring found = scanDirForGame(joinPath(dir, name), depth + 1, maxDepth);
		if (!found.empty()) { FindClose(h); return found; }
	} while (FindNextFileW(h, &fd));
	FindClose(h);
	return {};
}

std::wstring findGameAuto() {
	const wchar_t* common[] = {
		L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Rob Run",
		L"C:\\Program Files\\Steam\\steamapps\\common\\Rob Run",
		L"D:\\SteamLibrary\\steamapps\\common\\Rob Run",
		L"E:\\SteamLibrary\\steamapps\\common\\Rob Run",
		L"F:\\SteamLibrary\\steamapps\\common\\Rob Run",
	};
	for (auto p : common) {
		if (dirExists(p) && fileExists(joinPath(p, L"GameAssembly.dll")) && !findMetadata(p).empty()) return p;
	}

	std::vector<std::wstring> roots;
	DWORD mask = GetLogicalDrives();
	for (int i = 0; i < 26; ++i) {
		if (!(mask & (1u << i))) continue;
		wchar_t root[4] = { (wchar_t)(L'A' + i), L':', L'\\', 0 };
		UINT type = GetDriveTypeW(root);
		if (type == DRIVE_FIXED || type == DRIVE_REMOVABLE) roots.push_back(root);
	}
	for (const auto& root : roots) {
		std::wstring found = scanDirForGame(root, 0, 8);
		if (!found.empty()) return found;
	}
	return {};
}

std::wstring resolveGameDir(const std::wstring& arg) {
	std::wstring p = arg;
	while (!p.empty() && (p.back() == L'"' || p.back() == L' ')) p.pop_back();
	if (fileExists(p)) {
		std::wstring low = p;
		std::transform(low.begin(), low.end(), low.begin(), ::towlower);
		if (low.size() >= 16 && low.rfind(L"gameassembly.dll") == low.size() - 16) return dirnameOf(p);
		return dirnameOf(p);
	}
	if (dirExists(p)) return p;
	return {};
}

int runDump(const std::wstring& gameDir, const std::wstring& outArg) {
	std::wstring asmPath = joinPath(gameDir, L"GameAssembly.dll");
	if (!fileExists(asmPath)) {
		msgBox(L"GameAssembly.dll not found in:\n" + gameDir, L"dumper", MB_OK | MB_ICONERROR);
		return 1;
	}
	std::wstring metaPath = findMetadata(gameDir);
	if (metaPath.empty()) {
		msgBox(L"global-metadata.dat not found in:\n" + gameDir, L"dumper", MB_OK | MB_ICONERROR);
		return 1;
	}

	std::wstring outPath = outArg;
	if (outPath.empty()) {
		wchar_t selfPath[MAX_PATH]{};
		GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
		outPath = joinPath(dirnameOf(selfPath), L"dump.cs");
	}

	try {
		auto ga = GameAssembly::load(asmPath);
		auto meta = Metadata::load(metaPath);
		buildDump(ga, meta, outPath);
		msgBox(L"Saved:\n" + outPath + L"\n" + joinPath(dirnameOf(outPath), L"rvas.cs") + L"\n" + joinPath(dirnameOf(outPath), L"offsets.cs"), L"dumper", MB_OK | MB_ICONINFORMATION);
		return 0;
	} catch (const std::exception& e) {
		msgBox(L"Dump failed:\n" + widen(e.what()), L"dumper", MB_OK | MB_ICONERROR);
		return 1;
	}
}

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
	int argc = 0;
	LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	std::wstring gameArg;
	std::wstring outArg;
	for (int i = 1; i < argc; ++i) {
		std::wstring a = argv[i];
		if (a == L"--game" && i + 1 < argc) { gameArg = argv[++i]; continue; }
		if (a == L"--out" && i + 1 < argc) { outArg = argv[++i]; continue; }
		if (a == L"-h" || a == L"--help") {
			msgBox(L"Usage:\n  dumper.exe --game <game folder> [--out dump.cs]", L"dumper");
			if (argv) LocalFree(argv);
			return 0;
		}
	}
	if (argv) LocalFree(argv);

	std::wstring gameDir;
	if (!gameArg.empty()) {
		gameDir = resolveGameDir(gameArg);
		if (gameDir.empty()) {
			msgBox(L"Game folder not found.", L"dumper", MB_OK | MB_ICONERROR);
			return 1;
		}
	} else {
		int choice = MessageBoxW(nullptr,
			L"Choose how to find the game:\n\nYes - Auto scan drives\nNo - Select folder manually",
			L"dumper", MB_YESNOCANCEL | MB_ICONQUESTION);
		if (choice == IDCANCEL) return 0;
		if (choice == IDYES) {
			gameDir = findGameAuto();
			if (gameDir.empty()) {
				msgBox(L"Could not find ROB RUN automatically.\nTry manual selection.", L"dumper", MB_OK | MB_ICONERROR);
				return 1;
			}
		} else {
			gameDir = pickFolder();
			if (gameDir.empty()) return 0;
		}
	}

	return runDump(gameDir, outArg);
}
