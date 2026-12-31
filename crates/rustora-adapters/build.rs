use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../api/proto");
    let proto_file = proto_root.join("cri/v1/api.proto");

    println!("cargo:rerun-if-changed={}", proto_file.display());
    println!("cargo:rerun-if-changed={}", proto_root.display());

    let protoc_path = protoc_bin_vendored::protoc_bin_path()?;
    let mut prost_config = prost_build::Config::new();
    prost_config.protoc_executable(protoc_path);
    // These hold secrets. `src/cri/redacted.rs` has their `Debug`.
    prost_config.skip_debug([
        ".runtime.v1.AuthConfig",
        ".runtime.v1.ContainerConfig",
        ".runtime.v1.KeyValue",
    ]);

    tonic_prost_build::configure()
        .build_client(true)
        // Only the mock runtime of the unit tests uses the server side.
        .build_server(true)
        .server_mod_attribute("runtime.v1", "#[cfg(test)]")
        .generate_default_stubs(true)
        // Lets the call executor know whether a request was sent.
        .codec_path("crate::cri::call::GatedCodec")
        .compile_with_config(prost_config, &[proto_file], &[proto_root])?;

    Ok(())
}
