package runtimewasm

import _ "embed"

// ModuleName is the name exported by the bundled runtime detector module.
const ModuleName = "trivy-runtime-detector"

// ModuleVersion is the pinned upstream release tag from github.com/vennemp/trivy-runtime-detector.
const ModuleVersion = "v0.2.0"

// ResourceTypeJDK is the Trivy CustomResource Type emitted for OpenJDK release files.
const ResourceTypeJDK = "jdk-release"

// ResourceTypeNode is the Trivy CustomResource Type emitted for Node.js runtimes.
const ResourceTypeNode = "node-runtime"

// ModuleFileName is the file name written into Trivy's --module-dir.
const ModuleFileName = "trivy-runtime-detector-analyzer.wasm"

// ModuleBytes holds the pinned analyzer-only wasip1/wasm Trivy module binary.
//
//go:embed trivy-runtime-detector-analyzer.wasm
var ModuleBytes []byte
