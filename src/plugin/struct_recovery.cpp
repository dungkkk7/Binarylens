#include "struct_recovery.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <regex>
#include <sstream>

namespace binarylens {
namespace {

void Trim(std::string& value) {
    const size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        value.clear();
        return;
    }
    const size_t last = value.find_last_not_of(" \t\r\n");
    value = value.substr(first, last - first + 1);
}

bool ParseUnsigned(const std::string& raw, uint64_t* value) {
    if (!value)
        return false;
    std::string text = raw;
    Trim(text);
    if (text.empty())
        return false;

    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 0);
    if (end == text.c_str() || *end != '\0')
        return false;
    *value = static_cast<uint64_t>(parsed);
    return true;
}

bool ParseDouble(const std::string& raw, double* value) {
    if (!value)
        return false;
    std::string text = raw;
    Trim(text);
    if (text.empty())
        return false;

    char* end = nullptr;
    const double parsed = std::strtod(text.c_str(), &end);
    if (end == text.c_str() || *end != '\0' || !std::isfinite(parsed))
        return false;
    *value = parsed;
    return true;
}

std::map<std::string, std::string> ParseAttributes(const std::string& raw) {
    std::map<std::string, std::string> attributes;
    std::stringstream stream(raw);
    std::string token;
    while (std::getline(stream, token, ';')) {
        const size_t separator = token.find('=');
        if (separator == std::string::npos)
            continue;
        std::string key = token.substr(0, separator);
        std::string value = token.substr(separator + 1);
        Trim(key);
        Trim(value);
        if (!key.empty() && !value.empty())
            attributes[key] = value;
    }
    return attributes;
}

std::string SectionName(const std::string& line) {
    if (line.size() < 2 || line.front() != '[' || line.back() != ']')
        return "";
    return line.substr(1, line.size() - 2);
}

uint32_t WidthFromTypeHint(std::string hint) {
    Trim(hint);
    if (hint.find("_BYTE") != std::string::npos || hint == "char" || hint == "uint8_t")
        return 1;
    if (hint.find("_WORD") != std::string::npos || hint == "short" || hint == "uint16_t")
        return 2;
    if (hint.find("_DWORD") != std::string::npos || hint == "int" || hint == "uint32_t")
        return 4;
    if (hint.find("_QWORD") != std::string::npos || hint == "long long" || hint == "uint64_t")
        return 8;
    return 0;
}

void AddAccess(
    std::vector<StructAccessEvidence>* output,
    const std::string& base,
    const std::string& type_hint,
    uint64_t offset,
    uint32_t width,
    uint32_t offset_scale,
    const std::string& line
) {
    if (!output || base.empty())
        return;
    StructAccessEvidence access;
    access.base = base;
    access.offset = offset * (offset_scale == 0 ? 1 : offset_scale);
    access.width = width;
    access.type_hint = type_hint;
    access.source = line;
    access.operation = line.find('=') != std::string::npos ? "write-or-readwrite" : "read";
    output->push_back(std::move(access));
}

} // namespace

std::vector<StructAccessEvidence> ExtractStructAccessEvidence(const std::string& pseudocode) {
    std::vector<StructAccessEvidence> accesses;
    std::istringstream lines(pseudocode);
    std::string line;

    // Matches *(_DWORD *)(obj + 0x8). The type hint also gives the access width.
    const std::regex casted_access(
        R"REGEX(\*\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\*\s*\)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(0[xX][0-9A-Fa-f]+|[0-9]+)\s*\))REGEX"
    );
    // Matches *((_QWORD *)obj + 1), where the index is scaled by the cast type.
    const std::regex indexed_access(
        R"REGEX(\(\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\*\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(0[xX][0-9A-Fa-f]+|[0-9]+)\s*\))REGEX"
    );
    std::smatch match;
    while (std::getline(lines, line)) {
        Trim(line);
        if (line.empty())
            continue;

        if (std::regex_search(line, match, casted_access)) {
            uint64_t offset = 0;
            ParseUnsigned(match[3].str(), &offset);
            const uint32_t width = WidthFromTypeHint(match[1].str());
            AddAccess(&accesses, match[2].str(), match[1].str(), offset, width, 1, line);
        }

        if (std::regex_search(line, match, indexed_access)) {
            uint64_t index = 0;
            ParseUnsigned(match[3].str(), &index);
            const uint32_t width = WidthFromTypeHint(match[1].str());
            AddAccess(&accesses, match[2].str(), match[1].str(), index, width, width, line);
        }
    }

    std::sort(accesses.begin(), accesses.end(), [](const auto& left, const auto& right) {
        if (left.base != right.base)
            return left.base < right.base;
        if (left.offset != right.offset)
            return left.offset < right.offset;
        return left.source < right.source;
    });
    accesses.erase(std::unique(accesses.begin(), accesses.end(), [](const auto& left, const auto& right) {
        return left.base == right.base && left.offset == right.offset && left.width == right.width;
    }), accesses.end());
    return accesses;
}

std::vector<StructCandidate> GroupStructAccessEvidence(
    const std::vector<StructAccessEvidence>& accesses,
    size_t minimum_members
) {
    std::map<std::string, StructCandidate> grouped;
    for (const StructAccessEvidence& access : accesses) {
        if (access.base.empty() || access.width == 0)
            continue;
        StructCandidate& candidate = grouped[access.base];
        candidate.base = access.base;
        candidate.id = "object_" + access.base;

        auto member = std::find_if(candidate.members.begin(), candidate.members.end(), [&](const auto& item) {
            return item.offset == access.offset;
        });
        if (member == candidate.members.end()) {
            StructMemberCandidate new_member;
            new_member.offset = access.offset;
            new_member.size = access.width;
            new_member.name = "field_0x";
            std::ostringstream offset;
            offset << std::hex << access.offset;
            new_member.name += offset.str();
            new_member.type = access.type_hint.empty() ? "uint8_t" : access.type_hint;
            new_member.confidence = access.width > 0 ? 0.55 : 0.0;
            new_member.evidence = access.source;
            candidate.members.push_back(std::move(new_member));
        }
        else if (member->size != access.width) {
            // A conflicting access width is deliberately not merged into a safe layout.
            member->size = 0;
        }
        candidate.size = std::max(candidate.size, access.offset + access.width);
    }

    std::vector<StructCandidate> result;
    for (auto& entry : grouped) {
        StructCandidate candidate = std::move(entry.second);
        if (candidate.members.size() < minimum_members)
            continue;
        candidate.confidence = std::min(0.90, 0.50 + 0.10 * static_cast<double>(candidate.members.size()));
        result.push_back(std::move(candidate));
    }
    return result;
}

bool ValidateStructCandidate(const StructCandidate& candidate, std::string* reason) {
    auto fail = [&](const std::string& message) {
        if (reason)
            *reason = message;
        return false;
    };

    if (candidate.id.empty() || candidate.base.empty())
        return fail("missing object id or base");
    if (candidate.size == 0)
        return fail("struct size is zero");
    if (candidate.confidence < 0.0 || candidate.confidence > 1.0)
        return fail("struct confidence is outside [0,1]");
    if (candidate.members.size() < 2)
        return fail("at least two members are required");

    std::vector<StructMemberCandidate> members = candidate.members;
    std::sort(members.begin(), members.end(), [](const auto& left, const auto& right) {
        return left.offset < right.offset;
    });
    uint64_t previous_end = 0;
    for (const StructMemberCandidate& member : members) {
        if (member.name.empty() || member.type.empty())
            return fail("member name or type is empty");
        if (member.size == 0)
            return fail("member size is zero");
        if (member.confidence < 0.0 || member.confidence > 1.0)
            return fail("member confidence is outside [0,1]");
        if (member.offset + member.size > candidate.size)
            return fail("member exceeds struct size");
        if (member.offset < previous_end)
            return fail("members overlap");
        previous_end = member.offset + member.size;
    }
    return true;
}

bool ParseStructResponseText(
    const std::string& response,
    std::vector<StructCandidate>* candidates,
    std::vector<StructBindingCandidate>* bindings,
    std::string* reason
) {
    if (!candidates || !bindings) {
        if (reason)
            *reason = "null output";
        return false;
    }
    candidates->clear();
    bindings->clear();

    std::map<std::string, size_t> candidate_indexes;
    std::istringstream input(response);
    std::string line;
    std::string section;
    while (std::getline(input, line)) {
        Trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#')
            continue;
        if (!line.empty() && line.front() == '[' && line.back() == ']') {
            section = SectionName(line);
            continue;
        }
        const size_t separator = line.find('=');
        if (separator == std::string::npos)
            continue;
        std::string key = line.substr(0, separator);
        std::string value = line.substr(separator + 1);
        Trim(key);
        Trim(value);

        if (section == "StructCandidates") {
            const auto attributes = ParseAttributes(value);
            StructCandidate candidate;
            candidate.id = key;
            candidate.base = attributes.count("base") ? attributes.at("base") : "";
            if (attributes.count("size"))
                ParseUnsigned(attributes.at("size"), &candidate.size);
            if (attributes.count("confidence"))
                ParseDouble(attributes.at("confidence"), &candidate.confidence);
            auto found = candidate_indexes.find(candidate.id);
            if (found == candidate_indexes.end()) {
                candidate_indexes[candidate.id] = candidates->size();
                candidates->push_back(std::move(candidate));
            }
            else {
                StructCandidate& existing = (*candidates)[found->second];
                existing.base = candidate.base;
                existing.size = candidate.size;
                existing.confidence = candidate.confidence;
            }
        }
        else if (section == "StructMembers") {
            const size_t split = key.rfind(".0x");
            if (split == std::string::npos)
                continue;
            const std::string object_id = key.substr(0, split);
            uint64_t offset = 0;
            if (!ParseUnsigned(key.substr(split + 1), &offset))
                continue;
            const auto attributes = ParseAttributes(value);
            auto found = candidate_indexes.find(object_id);
            if (found == candidate_indexes.end()) {
                candidate_indexes[object_id] = candidates->size();
                candidates->push_back(StructCandidate{});
                candidates->back().id = object_id;
                found = candidate_indexes.find(object_id);
            }
            StructMemberCandidate member;
            member.offset = offset;
            member.name = attributes.count("name") ? attributes.at("name") : "";
            member.type = attributes.count("type") ? attributes.at("type") : "";
            if (attributes.count("size")) {
                uint64_t parsed_size = 0;
                ParseUnsigned(attributes.at("size"), &parsed_size);
                member.size = static_cast<uint32_t>(parsed_size);
            }
            if (attributes.count("confidence"))
                ParseDouble(attributes.at("confidence"), &member.confidence);
            if (attributes.count("evidence"))
                member.evidence = attributes.at("evidence");
            (*candidates)[found->second].members.push_back(std::move(member));
        }
        else if (section == "StructBindings") {
            const auto attributes = ParseAttributes(value);
            StructBindingCandidate binding;
            binding.object_id = key;
            binding.base = attributes.count("base") ? attributes.at("base") : "";
            binding.binding_type = attributes.count("type") ? attributes.at("type") : "pointer";
            if (attributes.count("confidence"))
                ParseDouble(attributes.at("confidence"), &binding.confidence);
            bindings->push_back(std::move(binding));
        }
    }

    for (StructCandidate& candidate : *candidates) {
        if (candidate.size == 0) {
            for (const StructMemberCandidate& member : candidate.members)
                candidate.size = std::max(candidate.size, member.offset + member.size);
        }
    }
    return true;
}

std::string FormatStructAccessEvidence(const std::vector<StructAccessEvidence>& accesses) {
    std::ostringstream output;
    output << "\n=== STRUCT ACCESS EVIDENCE (not a final type) ===\n";
    if (accesses.empty()) {
        output << "No constant-offset object accesses were extracted. Do not invent a struct.\n";
        return output.str();
    }
    for (const StructAccessEvidence& access : accesses) {
        output << "base=" << access.base
               << ", offset=0x" << std::hex << access.offset << std::dec
               << ", width=" << access.width
               << ", type_hint=" << (access.type_hint.empty() ? "unknown" : access.type_hint)
               << ", operation=" << access.operation
               << ", source=" << access.source << "\n";
    }
    return output.str();
}

} // namespace binarylens
