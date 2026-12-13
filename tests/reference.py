"""只读调用参考脚本；仅用仓库内的合成 fixture 生成参考区。"""
import importlib
import json
import pathlib
import shutil
import sys
import tempfile
import types

sys.dont_write_bytecode = True
reference, output = map(pathlib.Path, sys.argv[1:])
for name, path in [("lib", reference / "lib"), ("lib.common", reference / "lib/common"), ("lib.dn42", reference / "lib/dn42")]:
    package = types.ModuleType(name)
    package.__path__ = [str(path)]
    sys.modules[name] = package

DN42Registry = importlib.import_module("lib.dn42.dn42").DN42Registry
generate = importlib.import_module("lib.dn42.utils").generate_bind_zone_asn
output.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=output) as fixture:
    shutil.copytree(pathlib.Path(__file__).resolve().parent.parent / "testdata/registry", fixture, dirs_exist_ok=True)
    for path in pathlib.Path(fixture).rglob("*~*"):
        path.rename(path.with_name(path.name.replace("~", ":")))
    registry = DN42Registry(fixture)
    # Fixture 没有 Git 历史，固定的只是 SOA serial，不改变记录生成逻辑。
    registry.update_time = lambda **kwargs: "2026010101"
    zone = registry.dns("ns.example", "hostmaster.example").subtree(".", extra_nservers=["ns.example."])
    (output / "reference.zone").write_text(zone + 'static.dn42. IN TXT "static"\n')
    generate(registry, filename=str(output / "reference-asn.zone"), soa_nserver="ns.example", soa_contact="hostmaster.example", nservers=["ns.example."])
ptr = importlib.import_module("lib.common.ptr").rfc2317_ptr_for
prefixes = ["0.0.0.0/0", "172.20.0.0/17", "172.20.0.0/24", "172.20.0.128/25", "172.20.0.254/31", "172.20.0.255/32", "::/0", "fd00::/33", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"]
(output / "ptr-reference.json").write_text(json.dumps({p: [name + "." for name in ptr(p)] for p in prefixes}, indent=2) + "\n")
