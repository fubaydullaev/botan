#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Build and verify the scoped Ozmst suites and existing AES/GOST regressions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

MODULES = ["ozmst285", "ozmst285_alg1", "ozmst270_alg1", "ozmst270_alg3", "ozmst270_gamma",
           "ozmst270_mac", "ozmst286_alg1", "ozmst286_alg2", "pcurves_generic", "cbc", "cfb",
           "hex", "system_rng", "aes", "ecdh"]
SUITES = ["ozmst285_alg1_checked", "ozmst285_alg1_key", "ozmst285_alg1_128", "ozmst285_alg1_r",
          "ozmst270_alg1_keys", "ozmst286_alg1_generate", "ozmst270_alg1", "ozmst286_alg1_key",
          "ozmst286_alg1", "ozmst286_alg2", "ozmst270_mac", "ozmst270_gamma", "ozmst270_alg3",
          "ozmst285_alg1", "ozmst285_explicit", "hash_algos", "hash_security_level", "invalid_name_hash",
          "block_ciphers", "cipher_modes", "ec_group_registration"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def copy_data(source, destination):
    destination.mkdir()
    records = {}
    for path in sorted(source.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(source)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        original = path.read_bytes()
        canonical = original.replace(b"\r\n", b"\n") if path.suffix == ".vec" else original
        target.write_bytes(canonical)
        records[relative.as_posix()] = {"source_sha256": sha(original), "test_copy_sha256": sha(canonical),
                                      "crlf_normalized": canonical != original}
    return records


def read_report(directory, required):
    files = list(directory.glob("*.xml"))
    if len(files) != 1:
        raise ValueError("Expected one Botan XML report")
    root = ET.parse(files[0]).getroot()
    suites = root.findall("testsuite")
    names = [suite.get("name") for suite in suites]
    if len(names) != len(required) or set(names) != set(required):
        raise ValueError("Executed suite set differs from required scope")
    cases = root.findall(".//testcase")
    if int(root.get("tests", "0")) != len(cases) or not cases or int(root.get("failures", "-1")) != 0:
        raise ValueError("Missing or failed Botan execution")
    assertions = {}
    for suite in suites:
        entries = suite.findall("testcase")
        total = sum(int(case.get("assertions", "0")) for case in entries)
        if not entries or int(suite.get("tests", "0")) != len(entries) or total == 0 or int(suite.get("failures", "-1")):
            raise ValueError("Required suite did not execute passing assertions: " + str(suite.get("name")))
        assertions[suite.get("name")] = total
        for case in entries:
            if any(case.find(tag) is not None for tag in ("failure", "error", "skipped")):
                raise ValueError("Failed or skipped Botan case")
    if sum(assertions.values()) < 6000:
        raise ValueError("Expected at least 6000 scoped/regression assertions")
    if "ozmst286_alg2" in required:
        domain_cases = [case for suite in suites if suite.get("name") == "ozmst286_alg2"
                        for case in suite.findall("testcase")
                        if case.get("name") == "OZMST286 algorithm 2 domain admissibility"
                        and int(case.get("assertions", "0")) > 0]
        if len(domain_cases) != 1:
            raise ValueError("Required Ozmst domain admissibility case did not execute")
        rng_cases = [case for suite in suites if suite.get("name") == "ozmst286_alg2"
                     for case in suite.findall("testcase")
                     if case.get("name") == "OZMST286 algorithm 2 bounded scalar RNG"
                     and int(case.get("assertions", "0")) > 0]
        if len(rng_cases) != 1:
            raise ValueError("Required Ozmst bounded scalar RNG case did not execute")
    if "ec_group_registration" in required:
        registration = [case for suite in suites if suite.get("name") == "ec_group_registration"
                        for case in suite.findall("testcase")
                        if case.get("name") == "EC_Group odd-prime registration"
                        and int(case.get("assertions", "0")) > 0]
        if len(registration) != 1:
            raise ValueError("Required odd-prime registration case did not execute")
    if "ozmst286_alg2" in required:
        cofactor = [case for suite in suites if suite.get("name") == "ozmst286_alg2"
                    for case in suite.findall("testcase")
                    if case.get("name") == "OZMST286 algorithm 2 generic cofactor backend"
                    and int(case.get("assertions", "0")) > 0]
        if len(cofactor) != 1:
            raise ValueError("Required generic cofactor backend case did not execute")
    if "ec_group_registration" in required:
        for case_name in ("EC_Group explicit cofactor registration", "EC_Group generic cofactor ECDH"):
            entries = [case for suite in suites if suite.get("name") == "ec_group_registration"
                       for case in suite.findall("testcase") if case.get("name") == case_name
                       and int(case.get("assertions", "0")) > 0]
            if len(entries) != 1:
                raise ValueError("Required modern cofactor API case did not execute: " + case_name)
    groups = {suite.get("name"): suite.findall("testcase") for suite in suites}
    blocks = [case.get("name", "") for case in groups.get("block_ciphers", [])
              if int(case.get("assertions", "0")) > 0]
    modes = [case.get("name", "") for case in groups.get("cipher_modes", [])
             if int(case.get("assertions", "0")) > 0]
    for bits in (128, 192, 256):
        name = "AES-" + str(bits)
        if not any(value == name or value.startswith(name + " ") for value in blocks):
            raise ValueError("Missing existing AES block regression: " + name)
        for suffix in ("/CBC", "/CFB"):
            if not any(name + suffix in value for value in modes):
                raise ValueError("Missing existing AES mode regression: " + name + suffix)
    return {"xml_result_entries": len(cases),
            "positive_assertion_entries": sum(int(case.get("assertions", "0")) > 0 for case in cases),
            "assertions_by_suite": assertions, "assertions": sum(assertions.values()),
            "zero_assertion_vector_entries": sum(int(case.get("assertions", "0")) == 0 for case in cases),
            "aes_existing_primitive_and_modes_verified": True, "xml": str(files[0])}


def run(command, root, output, label, records, env):
    print("Running " + label, flush=True)
    log = output / (label + ".log")
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(x) for x in command], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, env=env, timeout=1800)
    records.append({"step": label, "argv": [str(x) for x in command], "exit_code": result.returncode})
    text = log.read_text(encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(label + " failed:\n" + "\n".join(line[:600] for line in text.splitlines()[-25:]))
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside the checkout")
    parser.add_argument("--cc", choices=("gcc", "clang"), default="gcc")
    parser.add_argument("--compiler", help="Explicit C++ compiler; defaults to g++ or clang++")
    parser.add_argument("--ninja", default="ninja")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--with-legacy-ec-point", action="store_true", help="Include optional existing legacy EC regression coverage")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[3]
    output = args.output.resolve()
    if output.is_relative_to(root) or not 1 <= args.jobs <= 64:
        raise ValueError("New external output and job count in 1..64 required")
    output.mkdir(parents=True)
    records = []
    try:
        compiler = shutil.which(args.compiler or ("g++" if args.cc == "gcc" else "clang++"))
        ninja = shutil.which(args.ninja)
        if compiler is None or ninja is None:
            raise ValueError("C++ compiler and Ninja executables required")
        env = os.environ.copy()
        env["PATH"] = str(Path(compiler).parent) + os.pathsep + env.get("PATH", "")
        version = run([compiler, "--version"], root, output, "compiler-version", records, env)
        requested_modules = list(MODULES)
        if args.with_legacy_ec_point:
            requested_modules.append("legacy_ec_point")
        data = output / "test-data"
        data_records = copy_data(root / "src/tests/data", data)
        build = output / "build-root"
        build.mkdir()
        platform = "mingw" if os.name == "nt" else "linux"
        run([sys.executable, root / "configure.py", "--cc=" + args.cc, "--cc-bin=" + compiler,
             "--os=" + platform, "--cpu=x86_64", "--with-build-dir=" + str(build), "--minimized-build",
             "--enable-modules=" + ",".join(requested_modules), "--build-targets=static,tests", "--without-documentation",
             "--disable-shared-library", "--build-tool=ninja"], root, output, "configure", records, env)
        config = json.loads((build / "build/build_config.json").read_text(encoding="utf-8"))
        if not set(requested_modules).issubset(set(config["mod_list"])):
            raise ValueError("Requested modules missing from effective build")
        run([ninja, "-C", build, "-j", str(args.jobs), "tests"], root, output, "build", records, env)
        binary = build / ("botan-test.exe" if os.name == "nt" else "botan-test")
        listed = run([binary, "--list-tests"], root, output, "test-inventory", records, env).splitlines()
        if not set(SUITES).issubset(set(listed)):
            raise ValueError("Required test suites were not built")
        reports = output / "reports"
        reports.mkdir()
        run([binary, "--data-dir=" + str(data), "--test-results-dir=" + str(reports), "--test-threads=1"] + SUITES,
            root, output, "tests", records, env)
        execution = read_report(reports, SUITES)
        for name, info in data_records.items():
            if sha((root / "src/tests/data" / name).read_bytes()) != info["source_sha256"]:
                raise ValueError("Source fixture changed during execution: " + name)
            if sha((data / name).read_bytes()) != info["test_copy_sha256"]:
                raise ValueError("Test fixture copy changed during execution: " + name)
        legacy_enabled = "legacy_ec_point" in config["mod_list"]
        if legacy_enabled != args.with_legacy_ec_point:
            raise ValueError("Unexpected legacy EC dependency in effective build")
        report = {"complete": True, "compiler": version.strip(), "test_binary_sha256": sha(binary.read_bytes()),
                  "effective_modules": config["mod_list"], "legacy_ec_point_enabled": legacy_enabled,
                  "required_suites": SUITES, "execution": execution, "test_data": data_records, "commands": records,
                  "scope": "Scoped Ozmst plus existing primitive/mode regressions, not full Botan CI or production conformance"}
        (output / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k not in ("commands", "test_data")}, indent=2), flush=True)
        return 0
    except Exception as error:
        (output / "validation.json").write_text(json.dumps({"complete": False, "error": str(error),
                                                           "commands": records}, indent=2) + "\n", encoding="utf-8")
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
