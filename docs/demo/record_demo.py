"""Record `n1scan demo` as frames for render.py, paced so it can be read.

    go build -o n1scan ./cmd/n1scan
    python docs/demo/record_demo.py ./n1scan docs/demo/demo-frames.json
    python docs/demo/render.py docs/demo/demo-frames.json docs/demo-cli.gif --cols 104 --rows 31 --colors 128

The output is the real output of the command (with --color); only the
timing is changed: lines appear one by one and the screen holds on the
finding, the fix and the result.
"""
import json
import subprocess
import sys

exe, out = sys.argv[1], sys.argv[2]
text = subprocess.run([exe, "demo", "--color"], capture_output=True, text=True, encoding="utf-8", check=True).stdout
lines = text.rstrip("\n").split("\n")

prompt = "\x1b[1;32m$\x1b[0m "
command = "npx n1scan demo"
label = "n1scan demo: a real N+1, a simulated PostgreSQL, nothing to install"
frames = []
t = 0.0
# type the command
for i in range(len(command) + 1):
    frames.append({"at": round(t, 3), "text": prompt + command[:i], "label": label})
    t += 0.06
t += 0.5
shown = [prompt + command]
for line in lines:
    shown.append(line)
    frames.append({"at": round(t, 3), "text": "\n".join(shown), "label": label})
    plain = line.replace("\x1b[0m", "")
    if "parent proven" in plain and "/12 " in plain:
        t += 2.4  # the proof in the summary
    elif plain.strip().startswith("1)") or "1)" in plain[:12] or "2)" in plain[:12]:
        t += 0.9
    elif "page built" in plain:
        t += 1.4
    elif "FIXED" in plain:
        t += 2.0
    else:
        t += 0.11
frames.append({"at": round(t + 6.0, 3), "text": "\n".join(shown), "label": label})
with open(out, "w", encoding="utf-8") as f:
    json.dump(frames, f)
print(f"{out}: {len(frames)} frames, {t + 6:.1f}s, {len(shown)} lines")
