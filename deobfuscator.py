#!/usr/bin/env python3
"""javascript-obfuscator ডিঅবফাস্কেটর। ইনপুটের কোনো কোড চালানো হয় না।
ব্যবহার: python deobfuscator.py input.js -o output.js"""
import argparse, base64, json, re, sys
from urllib.parse import unquote

TOKEN = re.compile(r"""(?P<ws>\s+)|(?P<com>//[^\n]*|/\*.*?\*/)
|(?P<str>'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")|(?P<tpl>`(?:\\.|[^`\\])*`)
|(?P<num>0[xXbBoO][\da-fA-F_]+n?|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?n?)
|(?P<name>(?:[^\W\d]|\$)[\w$]*)
|(?P<op>>>>=|\.\.\.|===|!==|>>>|\*\*=|<<=|>>=|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[{}()\[\];,<>+\-*/%&|^!~?:=.@#])""", re.S | re.X)
REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*")
KEYWORDS = {"return", "typeof", "case", "delete", "void", "throw", "new", "in", "of", "else", "do", "yield", "await", "instanceof", "const", "let", "var"}

class T:
    def __init__(s, kind, v, nl=False): s.kind, s.v, s.nl = kind, v, nl

def tokenize(src):
    out, i, nl = [], 0, False
    while i < len(src):
        prev = out[-1] if out else None
        regex_ok = not prev or (prev.kind == "op" and prev.v not in ")]}") or prev.v in KEYWORDS
        m = None
        if src[i] == "/" and regex_ok and src[i:i+2] not in ("//", "/*"):
            m = REGEX.match(src, i)
        kind = "regex" if m else None
        if not m:
            m = TOKEN.match(src, i)
            if not m: sys.exit(f"অচেনা অক্ষর, অবস্থান {i}: {src[i:i+20]!r}")
            kind = m.lastgroup
        if kind in ("ws", "com"): nl = nl or "\n" in m.group()
        else:
            out.append(T(kind, m.group(), nl)); nl = False
        i = m.end()
    return out

def unescape(lit):
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}
    def fix(m):
        e = m.group(1)
        if e[0] in "xu" and len(e) > 1: return chr(int(e[1:].strip("{}"), 16))
        return simple.get(e, e)
    return re.sub(r"\\(x[\da-fA-F]{2}|u\{[\da-fA-F]+\}|u[\da-fA-F]{4}|.)", fix, lit[1:-1], flags=re.S)

def quote(s): return T("str", json.dumps(s, ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))

def match(t, i):
    """i অবস্থানের ব্র্যাকেটের জোড়া খুঁজে বের করে"""
    o = t[i].v; c = {"(": ")", "[": "]", "{": "}"}[o]; d = 0
    for j in range(i, len(t)):
        if t[j].kind == "op":
            d += (t[j].v == o) - (t[j].v == c)
            if d == 0: return j
    raise ValueError("ব্র্যাকেট মেলেনি")

def evaluate(t, lookup):
    """শুধু সংখ্যার হিসাব: + - * / parseInt() এবং ডিকোডার কল"""
    p = 0
    def peek(): return t[p].v if p < len(t) else None
    def take():
        nonlocal p; p += 1; return t[p-1]
    def expr():
        v = term()
        while peek() in ("+", "-"):
            v = v + term() if take().v == "+" else v - term()
        return v
    def term():
        v = atom()
        while peek() in ("*", "/"):
            if take().v == "*": v *= atom()
            else:
                d = atom(); v = v / d if d else float("nan")
        return v
    def atom():
        x = take()
        if x.v == "-": return -atom()
        if x.v == "+": return atom()
        if x.v == "(":
            v = expr(); take(); return v
        if x.kind == "num": return int(x.v, 0) if x.v[:2].lower() in ("0x", "0b", "0o") else float(x.v)
        if x.v == "parseInt":
            take(); s = expr(); take()
            m = re.match(r"\s*[+-]?\d+", str(s))
            return int(m.group()) if m else float("nan")
        if x.kind == "name" and peek() == "(":
            end = match(t, p); args = t[p+1:end]
            skip(end + 1); return lookup(x.v, args)
        raise ValueError("হিসাব করা যায়নি")
    def skip(n):
        nonlocal p; p = n
    v = expr()
    if p != len(t): raise ValueError("অসম্পূর্ণ হিসাব")
    return v

def split_args(t):
    parts, cur, d = [], [], 0
    for x in t:
        if x.kind == "op": d += (x.v in "([{") - (x.v in ")]}")
        if x.v == "," and d == 0: parts.append(cur); cur = []
        else: cur.append(x)
    return parts + [cur]

def b64(s):
    s = s.swapcase().rstrip("=")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")

def rc4(data, key):
    S, j, out = list(range(256)), 0, []
    for i in range(256):
        j = (j + S[i] + ord(key[i % len(key)])) % 256; S[i], S[j] = S[j], S[i]
    i = j = 0
    for ch in data:
        i = (i + 1) % 256; j = (j + S[i]) % 256; S[i], S[j] = S[j], S[i]
        out.append(chr(ord(ch) ^ S[(S[i] + S[j]) % 256]))
    return "".join(out)

def functions(t):
    for i in range(len(t) - 3):
        if t[i].v == "function" and t[i+1].kind == "name" and t[i+2].v == "(":
            close = match(t, i+2)
            yield i, t[i+1].v, t[i+3:close], close+1, match(t, close+1)

def decode_strings(t):
    """স্ট্রিং অ্যারে, রোটেশন ও ডিকোডার কল সমাধান করে"""
    arrays = {}
    for i, name, params, a, b in functions(t):
        if not params and a+4 < b and t[a+4].v == "[":
            end = match(t, a+4)
            items = [x for x in split_args(t[a+5:end]) if x]
            if items and all(len(x) == 1 and x[0].kind == "str" for x in items):
                arrays[name] = ([unescape(x[0].v) for x in items], i, b)
    decoders = {}
    for i, name, params, a, b in functions(t):
        body = t[a:b+1]
        arr = next((x.v for x in body if x.v in arrays and x.v != name), None)
        if not arr or not params: continue
        p = params[0].v
        for k in range(len(body)-4):
            if [x.v for x in body[k:k+4]] == [p, "=", p, "-"]:
                e, d = k+4, 0
                while e < len(body) and not (d == 0 and body[e].v in (";", ",", "}", ")")):
                    d += (body[e].v == "(") - (body[e].v == ")"); e += 1
                offset = evaluate(body[k+4:e], None)
                nums = [int(x.v, 0) for x in body if x.kind == "num" and x.v.startswith("0x")]
                alpha = any(x.kind == "str" and unescape(x.v).startswith("abcdefghij") for x in body)
                enc = "rc4" if alpha and 256 in nums else "base64" if alpha else "none"
                decoders[name] = (arr, int(offset), enc, i, b)
                break
    if not decoders: return t, 0
    alias = {n: n for n in decoders}
    changed = True
    while changed:
        changed = False
        for i in range(len(t)-2):
            if t[i+1].v == "=" and t[i+2].v in alias and t[i].kind == "name" and t[i].v not in alias \
               and (i+3 >= len(t) or t[i+3].v != "("):
                alias[t[i].v] = alias[t[i+2].v]; changed = True

    def lookup(fn, args):
        if fn not in alias: raise ValueError("ডিকোডার নয়")
        arr, offset, enc, _, _ = decoders[alias[fn]]
        a = split_args(args)
        idx = a[0]
        num = int(unescape(idx[0].v), 0) if len(idx) == 1 and idx[0].kind == "str" else int(evaluate(idx, lookup))
        pos = num - offset
        if not 0 <= pos < len(arrays[arr][0]): raise ValueError("সীমার বাইরে")
        s = arrays[arr][0][pos]
        if enc == "base64": return b64(s)
        if enc == "rc4": return rc4(unquote(b64(s).encode("utf-8").decode("utf-8")) if "%" in s else b64(s), unescape(a[1][0].v))
        return s

    removed = []
    # রোটেশন IIFE
    for i in range(len(t)):
        if t[i].v != "(" or i+1 >= len(t) or t[i+1].v != "function": continue
        end = match(t, i); seg = t[i:end+1]
        arr = next((n for n in arrays if any(seg[k].v == n and seg[k+1].v == "," for k in range(len(seg)-1))), None)
        if not arr or not any(x.v == "while" for x in seg): continue
        k = max(n for n in range(len(seg)-1) if seg[n].v == arr and seg[n+1].v == ",")
        e = k+2; d = 0
        while not (d == 0 and seg[e].v == ")"):
            d += (seg[e].v == "(") - (seg[e].v == ")"); e += 1
        target = evaluate(seg[k+2:e], None)
        start = next(n for n, x in enumerate(seg) if x.v == "parseInt")
        while seg[start-1].v != "=": start -= 1
        stop, d = start, 0
        while not (d == 0 and seg[stop].v in (";", ",")):
            d += (seg[stop].v == "(") - (seg[stop].v == ")"); stop += 1
        values = arrays[arr][0]
        for _ in range(len(values)):
            try:
                if evaluate(seg[start:stop], lookup) == target: break
            except (ValueError, UnicodeError): pass
            values.append(values.pop(0))
        else: sys.exit("স্ট্রিং অ্যারের রোটেশন সমাধান করা যায়নি")
        removed.append((i, end + (end+1 < len(t) and t[end+1].v == ";")))

    removed += [(v[1], v[2]) for v in arrays.values()] + [(v[3], v[4]) for v in decoders.values()]
    out, i, count, failed = [], 0, 0, 0
    skip = dict(removed)
    while i < len(t):
        if i in skip: i = skip[i] + 1; continue
        x = t[i]
        if x.v in alias and i+1 < len(t) and t[i+1].v == "(":
            end = match(t, i+1)
            try:
                s = quote(lookup(x.v, t[i+2:end])); s.nl = x.nl
                out.append(s); count += 1; i = end+1; continue
            except (ValueError, IndexError, UnicodeError): failed += 1
        out.append(x); i += 1
    if failed:
        print(f"সতর্কতা: {failed}টি কল ডিকোড হয়নি, মূল কোড রাখা হলো", file=sys.stderr)
        return t, 0
    # অপ্রয়োজনীয় alias (const a = b;) মুছে ফেলা
    clean, i = [], 0
    while i < len(out):
        w = [x.v for x in out[i:i+5]]
        if len(w) == 5 and w[0] in ("const", "let", "var") and w[2] == "=" and w[1] in alias and w[3] in alias and w[4] == ";":
            i += 5; continue
        clean.append(out[i]); i += 1
    return clean, count

def simplify(t):
    for x in t:
        if x.kind == "str": x.v = quote(unescape(x.v)).v
    out, i = [], 0
    while i < len(t):
        w = [x.v for x in t[i:i+4]]
        prev = out[-1] if out else None
        nxt = lambda n: t[i+n].v if i+n < len(t) else ""
        unary_ok = nxt(4 if w[:2] == ["!", "!"] else 3) not in (".", "[", "(")
        if w == ["!", "!", "[", "]"] and unary_ok:
            out.append(T("name", "true", t[i].nl)); i += 4; continue
        if w[:3] == ["!", "[", "]"] and unary_ok:
            out.append(T("name", "false", t[i].nl)); i += 3; continue
        x = t[i]
        if x.kind == "num" and x.v.lower().startswith("0x") and nxt(1) != ".":
            x = T("num", str(int(x.v.rstrip("n"), 16)) + ("n" if x.v.endswith("n") else ""), x.nl)
        # 'ab' + 'cd' -> 'abcd'
        if x.kind == "str" and prev and prev.v == "+" and len(out) > 2 and out[-2].kind == "str" \
           and out[-3].v in ("(", "[", "{", ",", "=", ":", ";", "return", "+") and nxt(1) not in (".", "[", "(", "*", "/", "%", "**"):
            out.pop(); a = out.pop()
            s = quote(json.loads(a.v) + json.loads(x.v)); s.nl = a.nl
            out.append(s); i += 1; continue
        # obj["name"] -> obj.name
        if x.v == "[" and nxt(2) == "]" and t[i+1].kind == "str" and prev \
           and (prev.v in (")", "]") or prev.kind == "name" and prev.v not in KEYWORDS):
            key = json.loads(t[i+1].v)
            if re.fullmatch(r"[A-Za-z_$][\w$]*", key):
                out += [T("op", "."), T("name", key)]; i += 3; continue
        out.append(x); i += 1
    return out

def pretty(t):
    lines, cur, depth, paren = [], "", 0, 0
    def flush():
        nonlocal cur
        if cur.strip(): lines.append("  " * depth + cur.strip())
        cur = ""
    prev = None
    for i, x in enumerate(t):
        v = x.v
        if x.nl: flush()
        if v == "}" and x.kind == "op":
            flush(); depth = max(depth-1, 0)
        tight = not cur or v in (")", "]", ",", ";", ".", "?.", ":") or prev.v in ("(", "[", ".", "?.", "!", "~", "...") \
            or (v in ("(", "[") and (prev.v in (")", "]") or prev.kind == "name" and prev.v not in ("if", "for", "while", "switch", "catch", "return"))) \
            or (v in ("++", "--") and prev.kind == "name")
        cur += ("" if tight else " ") + v
        if x.kind == "op":
            paren += (v in "([") - (v in ")]")
            if v == "{": flush(); depth += 1
            elif v == ";" and paren <= 0: flush()
            elif v == "}" and (i+1 >= len(t) or t[i+1].v not in ("else", "catch", "finally", ")", ",", ";", "(", ".")): flush()
        prev = x
    flush()
    return "\n".join(lines) + "\n"

def deobfuscate(src):
    t = tokenize(src)
    try: t, n = decode_strings(t)
    except (ValueError, IndexError, StopIteration, UnicodeError) as e:
        print(f"সতর্কতা: স্ট্রিং অ্যারে ডিকোড করা যায়নি ({e})", file=sys.stderr); n = 0
    return pretty(simplify(t)), n

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="JavaScript ডিঅবফাস্কেটর")
    ap.add_argument("input"); ap.add_argument("-o", "--output", default="clean.js")
    a = ap.parse_args()
    with open(a.input, encoding="utf-8") as f: code, n = deobfuscate(f.read())
    with open(a.output, "w", encoding="utf-8") as f: f.write(code)
    print(f"সম্পন্ন: {n}টি স্ট্রিং ডিকোড হয়েছে -> {a.output}")
