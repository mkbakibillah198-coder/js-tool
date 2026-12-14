import ipaddress, re, socket, base64, binascii
from urllib.parse import urljoin, urlparse, unquote
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from flask import Flask, request, render_template_string
from deobfuscator import deobfuscate, unescape

LIMIT = 500_000
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
app.config["MAX_FORM_MEMORY_SIZE"] = 2_000_000

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *a): return None

def check_url(url):
    """সার্ভারের ভেতরের ঠিকানায় অনুরোধ আটকায় (SSRF সুরক্ষা)"""
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.port not in (None, 80, 443):
        raise ValueError("শুধু সাধারণ http/https লিংক দিন")
    for info in socket.getaddrinfo(u.hostname, None):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("এই ঠিকানা অনুমোদিত নয়")

def fetch(url):
    for _ in range(4):
        check_url(url)
        try:
            with build_opener(NoRedirect).open(Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=10) as r:
                data = r.read(LIMIT + 1)
        except HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                url = urljoin(url, e.headers["Location"]); continue
            raise
        if len(data) > LIMIT: raise ValueError("ফাইল অনেক বড় (সর্বোচ্চ 500KB)")
        return data.decode("utf-8", "replace"), url
    raise ValueError("অনেক বেশি রিডাইরেক্ট")

def unpack(code):
    """eval-ভিত্তিক স্তর খোলে, কোনো কোড না চালিয়ে"""
    s = code.strip()
    m = re.search(r"eval\(function\(p,a,c,k,e,[dr]\).*?\}\('(.*)',\s*(\d+),\s*(\d+),\s*'(.*?)'\.split\('\|'\)", s, re.S)
    if m:
        body, base, words = unescape("'" + m[1] + "'"), int(m[2]), m[4].split("|")
        digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        def word(w):
            n = 0
            for ch in w[0]:
                d = digits.find(ch)
                if d < 0 or d >= base: return w[0]
                n = n * base + d
            return words[n] if n < len(words) and words[n] else w[0]
        return re.sub(r"\b\w+\b", word, body)
    m = re.fullmatch(r"""eval\(\s*(atob|unescape|decodeURIComponent)\(\s*(["'])(.*?)\2\s*\)\s*\)\s*;?""", s, re.S)
    if m:
        if m[1] == "atob": return base64.b64decode(m[3]).decode("utf-8", "replace")
        return unquote(m[3])
    return None

def clean(code):
    if len(code) > LIMIT: raise ValueError("কোড অনেক বড় (সর্বোচ্চ 500KB)")
    layers = 0
    while layers < 5:
        inner = unpack(code)
        if inner is None: break
        code, layers = inner, layers + 1
    try:
        out, n = deobfuscate(code)
    except (Exception, SystemExit) as e:
        return f"// প্রক্রিয়া করা যায়নি: {e}\n{code}"
    return f"// খোলা স্তর: {layers}, ডিকোড করা স্ট্রিং: {n}\n{out}"

SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.S | re.I)

def process(text, name, url=None):
    if not re.match(r"\s*<", text): return [(name, clean(text))]
    results = []
    for i, (attrs, body) in enumerate(SCRIPT.findall(text)[:8], 1):
        src = re.search(r"""\bsrc\s*=\s*["']([^"']+)""", attrs)
        try:
            if src and url:
                link = urljoin(url, src[1]); results.append((link, clean(fetch(link)[0])))
            elif body.strip():
                results.append((f"{name} – script {i}", clean(body)))
        except Exception as e:
            results.append((f"script {i}", f"// আনা যায়নি: {e}"))
    return results or [(name, "// কোনো JavaScript পাওয়া যায়নি")]

PAGE = """<!doctype html><html lang="bn"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>JS ডিঅবফাস্কেটর</title>
<style>:root{color-scheme:light dark}body{font-family:sans-serif;max-width:800px;margin:auto;padding:16px}
input,textarea,button{width:100%;box-sizing:border-box;margin:6px 0;padding:10px;font-size:16px}
pre{border:1px solid #888;padding:10px;overflow:auto}</style>
<h2>JS ডিঅবফাস্কেটর</h2>
<form method="post" enctype="multipart/form-data">
<input name="url" type="url" placeholder="লিংক দিন (.js বা ওয়েবপেজ)">
<textarea name="code" rows="8" placeholder="অথবা কোড পেস্ট করুন"></textarea>
<input type="file" name="file"><button>কোড স্পষ্ট করুন</button></form>
{% if error %}<p>⚠️ {{error}}</p>{% endif %}
{% for name, code in results %}<h4>{{name}}</h4>
<button onclick="navigator.clipboard.writeText(this.nextElementSibling.textContent)">কপি</button>
<pre>{{code}}</pre>{% endfor %}</html>"""

@app.route("/", methods=["GET", "POST"])
def home():
    results, error = [], None
    if request.method == "POST":
        try:
            f, url, code = request.files.get("file"), request.form.get("url", "").strip(), request.form.get("code", "")
            if f and f.filename:
                data = f.read(LIMIT + 1)
                if len(data) > LIMIT or b"\0" in data: raise ValueError("500KB-এর ছোট টেক্সট ফাইল দিন")
                results = process(data.decode("utf-8", "replace"), f.filename)
            elif url:
                text, final = fetch(url); results = process(text, url, final)
            elif code.strip():
                results = process(code, "ফলাফল")
            else: error = "লিংক, কোড বা ফাইল দিন"
        except Exception as e:
            error = str(e)
    return render_template_string(PAGE, results=results, error=error)

if __name__ == "__main__":
    app.run(port=5000)
