#!/usr/bin/env python3
import sys
import re

def main():
    if len(sys.argv) != 2:
        print("Usage: patch_v4l2_mtk_camera.py <path/to/v4l2-ctrls.c>")
        sys.exit(1)

    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()

    fn_idx = src.find("void v4l2_ctrl_request_complete(")
    if fn_idx < 0:
        print("ERROR: void v4l2_ctrl_request_complete( not found in", path)
        sys.exit(1)

    sub = src[fn_idx:fn_idx + 2000]
    pattern = re.compile(
        r"(obj\s*=\s*media_request_object_find\(req,\s*&req_ops,\s*main_hdl\);\s*)"
        r"if\s*\(!obj\)\s*\{\s*int\s+ret;.*?obj\s*=\s*media_request_object_find\(req,\s*&req_ops,\s*main_hdl\);\s*\}",
        re.DOTALL,
    )
    m = pattern.search(sub)
    if m:
        replacement = (
            m.group(1)
            + "if (!obj)\n\t\treturn; /* Mover MT6895 mtk_aie ISP Request API null-safe exit */"
        )
        new_sub = sub[:m.start()] + replacement + sub[m.end():]
        new_src = src[:fn_idx] + new_sub + src[fn_idx + 2000:]
        with open(path, "w", encoding="utf-8") as f:
            f.write(new_src)
        print("[+] Patched v4l2_ctrl_request_complete() (!obj allocation block -> early return) in", path)
        return

    if re.search(r"obj\s*=\s*media_request_object_find\(req,\s*&req_ops,\s*main_hdl\);\s*if\s*\(!obj\)\s*return;", sub):
        print("[+] v4l2_ctrl_request_complete() already uses safe early return; no change needed.")
        return

    print("ERROR: Unexpected v4l2_ctrl_request_complete() structure in", path)
    print(sub[:900])
    sys.exit(1)

if __name__ == "__main__":
    main()
