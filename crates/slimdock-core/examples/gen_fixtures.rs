//! Generate synthetic docker-save format test tarballs.
//!
//! Run: `cargo run -p slimdock-core --example gen_fixtures`

use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;

fn main() {
    let out_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures");
    fs::create_dir_all(&out_dir).ok();

    gen_secret_image(out_dir.join("secret_deleted.tar"));
    gen_waste_image(out_dir.join("waste_example.tar"));
    println!("Generated test tarballs in {}", out_dir.display());
}

fn gen_secret_image(path: std::path::PathBuf) {
    let config = r#"{"architecture":"amd64","os":"linux","config":{},"history":[{"created_by":"FROM scratch"},{"created_by":"COPY secret.env /app/"},{"created_by":"RUN rm /app/secret.env"}]}"#;
    let manifest = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["test/secret-deleted:latest"],
        "Layers": [
            "sha256:aaa111/layer.tar",
            "sha256:bbb222/layer.tar",
            "sha256:ccc333/layer.tar"
        ]
    }]);
    build_docker_save(
        &path,
        &manifest.to_string(),
        config,
        &[
            ("sha256:aaa111", vec![]),
            (
                "sha256:bbb222",
                vec![(
                    "app/secret.env".into(),
                    b"DATABASE_PASSWORD=supersecret123\nAPI_KEY=AKIAIOSFODNN7EXAMPLE\n".to_vec(),
                )],
            ),
            ("sha256:ccc333", vec![]),
        ],
    );
}

fn gen_waste_image(path: std::path::PathBuf) {
    let config = r#"{"architecture":"amd64","os":"linux","config":{},"history":[{"created_by":"FROM scratch"},{"created_by":"RUN apt-get update"},{"created_by":"COPY app /app"}]}"#;
    let manifest = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["test/waste-example:latest"],
        "Layers": [
            "sha256:ddd444/layer.tar",
            "sha256:eee555/layer.tar",
            "sha256:fff666/layer.tar"
        ]
    }]);
    build_docker_save(
        &path,
        &manifest.to_string(),
        config,
        &[
            ("sha256:ddd444", vec![]),
            (
                "sha256:eee555",
                vec![
                    ("var/cache/apt/pkg.deb".into(), b"apt-cache-data".to_vec()),
                    (".git/objects/abc".into(), b"git-object".to_vec()),
                    ("shared.txt".into(), b"shared-content".to_vec()),
                ],
            ),
            (
                "sha256:fff666",
                vec![
                    ("app/main.sh".into(), b"#!/bin/sh\necho hello\n".to_vec()),
                    ("shared.txt".into(), b"shared-content".to_vec()),
                ],
            ),
        ],
    );
}

type LayerFiles = Vec<(String, Vec<u8>)>;

fn build_docker_save(
    out: &std::path::Path,
    manifest: &str,
    config: &str,
    layers: &[(&str, LayerFiles)],
) {
    let f = fs::File::create(out).unwrap();
    let enc = GzEncoder::new(f, Compression::default());
    let mut arc = tar::Builder::new(enc);

    add_bytes(&mut arc, "manifest.json", manifest.as_bytes());
    add_bytes(&mut arc, "config.json", config.as_bytes());

    for (digest, files) in layers {
        let layer_path = format!("{}/layer.tar", digest);
        let layer_bytes = build_layer_tar(files);
        add_bytes(&mut arc, &layer_path, &layer_bytes);
    }
    arc.finish().unwrap();
}

fn build_layer_tar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let buf = Vec::new();
    let enc = GzEncoder::new(buf, Compression::default());
    let mut arc = tar::Builder::new(enc);
    for (path, content) in files {
        add_bytes(&mut arc, path, content);
    }
    arc.finish().unwrap();
    let enc = arc.into_inner().unwrap();
    enc.finish().unwrap()
}

fn add_bytes<W: Write>(arc: &mut tar::Builder<W>, path: &str, data: &[u8]) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(data.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    arc.append_data(&mut hdr, path, data).unwrap();
}
