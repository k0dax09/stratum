//! Read-only benchmark fixture for an isolated installed module, never executes it.
#[allow(dead_code)]
#[path = "../src/modules/bundle/mod.rs"]
mod module_bundle;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root, id, schema, publisher, key] = args.as_slice() else {
        return Err("usage: module-store-fixture ROOT ID SCHEMA PUBLISHER PUBLIC_KEY".into());
    };
    let key = key
        .to_str()
        .and_then(module_bundle::decode_hex::<32>)
        .ok_or("invalid public key")?;
    let verified = module_bundle::verify_installed_release(
        std::path::Path::new(root),
        id.to_str().ok_or("invalid ID")?,
        schema.to_str().ok_or("invalid schema")?,
        publisher.to_str().ok_or("invalid publisher")?,
        &key,
    )?;
    println!("{}", serde_json::to_string(&verified.release)?);
    Ok(())
}
