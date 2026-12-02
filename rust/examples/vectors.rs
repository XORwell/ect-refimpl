//! Print the test vectors: `cargo run --example vectors > vectors/ect-vectors.json`
fn main() {
    println!("{}", serde_json::to_string_pretty(&wimse_ect::vectors::generate()).expect("json"));
}
