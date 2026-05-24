#!/usr/bin/env bash
# lib/detect.sh — Project type detection
# Examines repo contents to determine the runtime / ecosystem

detect_project() {
    local dir="$1"

    # Node / JS / TS
    if [[ -f "${dir}/package.json" ]]; then
        if grep -q '"typescript"' "${dir}/package.json" 2>/dev/null || \
           find "$dir" -maxdepth 2 -name "tsconfig.json" | grep -q .; then
            echo "nodejs-typescript"; return
        fi
        echo "nodejs"; return
    fi

    # Python
    if [[ -f "${dir}/requirements.txt" || -f "${dir}/setup.py" || \
          -f "${dir}/pyproject.toml" || -f "${dir}/Pipfile" ]]; then
        echo "python"; return
    fi

    # Go
    if [[ -f "${dir}/go.mod" ]]; then
        echo "go"; return
    fi

    # Rust
    if [[ -f "${dir}/Cargo.toml" ]]; then
        echo "rust"; return
    fi

    # Java / JVM
    if [[ -f "${dir}/pom.xml" ]]; then echo "java-maven"; return; fi
    if [[ -f "${dir}/build.gradle" || -f "${dir}/build.gradle.kts" ]]; then
        echo "java-gradle"; return
    fi

    # Ruby
    if [[ -f "${dir}/Gemfile" ]]; then echo "ruby"; return; fi

    # PHP
    if [[ -f "${dir}/composer.json" ]]; then echo "php"; return; fi

    # .NET
    if find "$dir" -maxdepth 2 -name "*.csproj" | grep -q .; then
        echo "dotnet"; return
    fi

    # Shell scripts
    if find "$dir" -maxdepth 2 -name "*.sh" | grep -q .; then
        echo "shell"; return
    fi

    echo "unknown"
}
