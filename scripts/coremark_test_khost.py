#! /usr/bin/env python3
import os, multiprocessing, subprocess, re, shutil, sys

RUN_COUNT = 3
base_path = f"{os.path.dirname(__file__)}/../experiments/performance/coremark-pro-mcu"
proj_path = f"{os.path.dirname(__file__)}/../"

testcases = [
    "cjpeg",
    "core",
    "linear",
    "nnet",
    "parser",
    "radix",
    "sha",
    "zip"
]

def compile_with_option(enable_apt: bool):
    build_path = os.path.join(proj_path, "build")
    subprocess.run(["bash", os.path.join(proj_path, "clean.sh")], check=True)
    os.mkdir(build_path)
    os.chdir(build_path)
    max_cores = multiprocessing.cpu_count() - 1
    if enable_apt:
        subprocess.run(["cmake", "-DCMAKE_BUILD_TYPE=Release", "../src"], check=True)
        subprocess.run(["make", f"-j{max_cores}"], check=True)
        shutil.copy("./runner/khost", "/tmp/khost-apt")
    else:
        subprocess.run(["cmake", "-DUSE_APT=OFF", "-DCMAKE_BUILD_TYPE=Release", "../src"], check=True)
        subprocess.run(["make", f"-j{max_cores}"], check=True)
        shutil.copy("./runner/khost", "/tmp/khost-napt")

def clean_with_option(enable_apt: bool):
    if enable_apt:
        if os.path.exists("/tmp/khost-apt"):
            os.remove("/tmp/khost-apt")
    else:
        if os.path.exists("/tmp/khost-napt"):
            os.remove("/tmp/khost-napt")


def is_raspberry_pi():
    try:
        with open("/proc/cpuinfo", "r") as f:
            cpuinfo = f.read().lower()
        return "raspberry pi" in cpuinfo or "bcm" in cpuinfo
    except FileNotFoundError:
        return False



def main():

    # Due to the intermediate files are different for different mode, so we must recompile.
    enable_apt = input("Enable APT ? [Y/N] (default: Y): ")
    enable_apt = False if enable_apt == "N" else True

    print(f"Compiling kvm runner with APT {'enabled' if enable_apt else 'disabled' }")
    compile_with_option(enable_apt)
    runner = "/tmp/khost-apt" if enable_apt else "/tmp/khost-napt"

    if not os.path.isfile(runner) or not os.access(runner, os.X_OK):
        raise RuntimeError(
            f"Runner is missing or not executable: {runner}\n"
            "Build/copy likely failed. Check cmake/make output above."
        )

    print("testing...")
    os.chdir(proj_path)
    results = {}
    for testcase in testcases:
        results[testcase] = []
    for i in range(0, RUN_COUNT):
        print(f"=============== Round{i + 1} ===============")
        for testcase in testcases:
            print(f"----------------- {testcase} -----------------")
            config_path = base_path + "/" + testcase + "/config.yml"
            input_path = base_path + "/random.bin"
            if is_raspberry_pi():
                cmd = [runner, "-m", "full", config_path, input_path]
            else:
                cmd = [runner, "-p", "-m", "full", config_path, input_path]
            res = subprocess.run(cmd, check=False, text=True, capture_output=True)
            if res.returncode != 0:
                print(f"Command failed (exit={res.returncode}): {' '.join(cmd)}", file=sys.stderr)
                if res.stderr:
                    print("stderr:", file=sys.stderr)
                    print(res.stderr, file=sys.stderr)
                if res.stdout:
                    print("stdout:", file=sys.stderr)
                    print(res.stdout, file=sys.stderr)
                if res.returncode == 127:
                    print(
                        "Hint: exit 127 usually means the executable or a required runtime dependency is missing.",
                        file=sys.stderr
                    )
                clean_with_option(enable_apt)
                raise subprocess.CalledProcessError(res.returncode, cmd, output=res.stdout, stderr=res.stderr)
            print(res.stdout)
            match = re.search(r'passing time:\s*([\d.]+)', res.stdout)
            if match:
                interval = float(match.group(1))
            else:
                print(f"Cannot find passing time in output for testcase: {testcase}", file=sys.stderr)
                clean_with_option(enable_apt)
                raise RuntimeError("Missing 'passing time' in runner output")
            results[testcase].append(interval)
    
    clean_with_option(enable_apt)
    
    print("="*50)
    print(f"%-20s " % "Test Case", end = "")
    for i in range(0, RUN_COUNT - 1):
        title = f"Round{i + 1}"
        print(f"%-10s " % title, end = "")
    title = f"Round{RUN_COUNT}"
    print(f"%-10s" % title)
    for testcase in testcases:
        rest = results[testcase]
        print(f"%-20s " % testcase, end = "")
        for i in range(0, RUN_COUNT - 1):
            print(f"%-10.3f " % rest[i], end = "")
        print(f"%-10.3f" % rest[RUN_COUNT - 1])
    print("="*50)

    print("all tests finished")

if __name__ == '__main__':
    main()
