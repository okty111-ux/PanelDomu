# Przed kompilacją: web/index.html -> web/index.html.gz (płytka wysyła stronę skompresowaną – ok. 4× szybciej)
Import("env")
import gzip, os
src = os.path.join(env["PROJECT_DIR"], "web", "index.html")
dst = src + ".gz"
with open(src, "rb") as f:
    data = f.read()
with open(dst, "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
print("index.html.gz: %d -> %d B" % (len(data), os.path.getsize(dst)))
