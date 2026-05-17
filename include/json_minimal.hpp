#pragma once

#include <string>
#include <vector>
#include <map>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <memory>
#include <algorithm>
#include <cctype>
#include <fstream>

class Json {
public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    using Array  = std::vector<Json>;
    using Object = std::map<std::string, Json>;

    Json()                          : type_(Type::Null)   {}
    Json(std::nullptr_t)            : type_(Type::Null)   {}
    Json(bool v)                    : type_(Type::Bool),   bval_(v)   {}
    Json(int v)                     : type_(Type::Int),    ival_(v)   {}
    Json(long v)                    : type_(Type::Int),    ival_((int)v)   {}
    Json(double v)                  : type_(Type::Double), dval_(v)   {}
    Json(const std::string& v)      : type_(Type::String), sval_(v)   {}
    Json(const char* v)             : type_(Type::String), sval_(v)   {}
    Json(const Array& v)            : type_(Type::Array),  arr_(v)    {}
    Json(const Object& v)           : type_(Type::Object), obj_(v)    {}

    bool is_null()   const { return type_ == Type::Null;   }
    bool is_bool()   const { return type_ == Type::Bool;   }
    bool is_int()    const { return type_ == Type::Int;    }
    bool is_double() const { return type_ == Type::Double; }
    bool is_number() const { return is_int() || is_double(); }
    bool is_string() const { return type_ == Type::String; }
    bool is_array()  const { return type_ == Type::Array;  }
    bool is_object() const { return type_ == Type::Object; }

    bool contains(const std::string& key) const {
        return is_object() && obj_.count(key);
    }

    bool        get_bool()   const { return bval_; }
    int         get_int()    const { return is_double() ? (int)dval_ : ival_; }
    double      get_double() const { return is_int() ? (double)ival_ : dval_; }
    std::string get_string() const { return sval_; }
    const Array&  get_array()  const { return arr_; }
    const Object& get_object() const { return obj_; }

    Json& operator[](const std::string& key) {
        if (type_ == Type::Null) type_ = Type::Object;
        return obj_[key];
    }
    const Json& operator[](const std::string& key) const {
        static Json null_val;
        auto it = obj_.find(key);
        return it != obj_.end() ? it->second : null_val;
    }
    Json& operator[](size_t idx) { return arr_[idx]; }
    const Json& operator[](size_t idx) const { return arr_[idx]; }

    size_t size() const {
        if (is_array())  return arr_.size();
        if (is_object()) return obj_.size();
        return 0;
    }

    void push_back(const Json& v) {
        if (type_ == Type::Null) type_ = Type::Array;
        arr_.push_back(v);
    }

    std::string dump(int indent = -1, int depth = 0) const {
        std::string ind  = (indent >= 0) ? std::string(indent * (depth+1), ' ') : "";
        std::string ind0 = (indent >= 0) ? std::string(indent * depth,     ' ') : "";
        std::string nl   = (indent >= 0) ? "\n" : "";
        std::string sep  = (indent >= 0) ? " "  : "";

        switch (type_) {
            case Type::Null:   return "null";
            case Type::Bool:   return bval_ ? "true" : "false";
            case Type::Int:    return std::to_string(ival_);
            case Type::Double: { std::ostringstream oss; oss << dval_; return oss.str(); }
            case Type::String: return "\"" + escape(sval_) + "\"";
            case Type::Array: {
                if (arr_.empty()) return "[]";
                std::string r = "[" + nl;
                for (size_t i = 0; i < arr_.size(); ++i) {
                    r += ind + arr_[i].dump(indent, depth + 1);
                    if (i + 1 < arr_.size()) r += ",";
                    r += nl;
                }
                return r + ind0 + "]";
            }
            case Type::Object: {
                if (obj_.empty()) return "{}";
                std::string r = "{" + nl;
                size_t i = 0;
                for (auto& [k, v] : obj_) {
                    r += ind + "\"" + escape(k) + "\":" + sep + v.dump(indent, depth + 1);
                    if (++i < obj_.size()) r += ",";
                    r += nl;
                }
                return r + ind0 + "}";
            }
        }
        return "null";
    }

    static Json parse(const std::string& src) {
        size_t pos = 0;
        Json val = parseValue(src, pos);
        skipWS(src, pos);
        if (pos != src.size())
            throw std::runtime_error("JSON parse error: trailing characters at pos " + std::to_string(pos));
        return val;
    }

    static Json parseFile(const std::string& filename) {
        std::ifstream f(filename);
        if (!f) throw std::runtime_error("Cannot open file: " + filename);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        return parse(content);
    }

private:
    Type        type_ = Type::Null;
    bool        bval_ = false;
    int         ival_ = 0;
    double      dval_ = 0.0;
    std::string sval_;
    Array       arr_;
    Object      obj_;

    static std::string escape(const std::string& s) {
        std::string r;
        for (char c : s) {
            if      (c == '"')  r += "\\\"";
            else if (c == '\\') r += "\\\\";
            else if (c == '\n') r += "\\n";
            else if (c == '\r') r += "\\r";
            else if (c == '\t') r += "\\t";
            else                r += c;
        }
        return r;
    }

    static void skipWS(const std::string& s, size_t& pos) {
        while (pos < s.size() && std::isspace((unsigned char)s[pos])) ++pos;
    }

    static Json parseValue(const std::string& s, size_t& pos) {
        skipWS(s, pos);
        if (pos >= s.size()) throw std::runtime_error("Unexpected end of JSON");
        char c = s[pos];
        if (c == '{') return parseObject(s, pos);
        if (c == '[') return parseArray(s, pos);
        if (c == '"') return Json(parseString(s, pos));
        if (c == 't') { pos += 4; return Json(true); }
        if (c == 'f') { pos += 5; return Json(false); }
        if (c == 'n') { pos += 4; return Json(nullptr); }
        if (c == '-' || std::isdigit((unsigned char)c)) return parseNumber(s, pos);
        throw std::runtime_error(std::string("Unexpected char '") + c + "' at pos " + std::to_string(pos));
    }

    static Json parseObject(const std::string& s, size_t& pos) {
        ++pos; 
        Json obj(Object{});
        skipWS(s, pos);
        if (pos < s.size() && s[pos] == '}') { ++pos; return obj; }
        while (pos < s.size()) {
            skipWS(s, pos);
            std::string key = parseString(s, pos);
            skipWS(s, pos);
            if (pos >= s.size() || s[pos] != ':')
                throw std::runtime_error("Expected ':' in object");
            ++pos;
            Json val = parseValue(s, pos);
            obj[key] = val;
            skipWS(s, pos);
            if (pos < s.size() && s[pos] == '}') { ++pos; return obj; }
            if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
            throw std::runtime_error("Expected ',' or '}' in object");
        }
        throw std::runtime_error("Unterminated object");
    }

    static Json parseArray(const std::string& s, size_t& pos) {
        ++pos; 
        Json arr(Array{});
        skipWS(s, pos);
        if (pos < s.size() && s[pos] == ']') { ++pos; return arr; }
        while (pos < s.size()) {
            arr.push_back(parseValue(s, pos));
            skipWS(s, pos);
            if (pos < s.size() && s[pos] == ']') { ++pos; return arr; }
            if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
            throw std::runtime_error("Expected ',' or ']' in array");
        }
        throw std::runtime_error("Unterminated array");
    }

    static std::string parseString(const std::string& s, size_t& pos) {
        skipWS(s, pos);
        if (pos >= s.size() || s[pos] != '"')
            throw std::runtime_error("Expected string at pos " + std::to_string(pos));
        ++pos;
        std::string r;
        while (pos < s.size() && s[pos] != '"') {
            if (s[pos] == '\\') {
                ++pos;
                switch (s[pos]) {
                    case '"':  r += '"';  break;
                    case '\\': r += '\\'; break;
                    case 'n':  r += '\n'; break;
                    case 'r':  r += '\r'; break;
                    case 't':  r += '\t'; break;
                    default:   r += s[pos]; break;
                }
            } else {
                r += s[pos];
            }
            ++pos;
        }
        if (pos >= s.size()) throw std::runtime_error("Unterminated string");
        ++pos; 
        return r;
    }

    static Json parseNumber(const std::string& s, size_t& pos) {
        size_t start = pos;
        bool isDouble = false;
        if (s[pos] == '-') ++pos;
        while (pos < s.size() && std::isdigit((unsigned char)s[pos])) ++pos;
        if (pos < s.size() && s[pos] == '.') { isDouble = true; ++pos; }
        while (pos < s.size() && std::isdigit((unsigned char)s[pos])) ++pos;
        if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
            isDouble = true; ++pos;
            if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
            while (pos < s.size() && std::isdigit((unsigned char)s[pos])) ++pos;
        }
        std::string num = s.substr(start, pos - start);
        if (isDouble) return Json(std::stod(num));
        return Json(std::stoi(num));
    }

};
