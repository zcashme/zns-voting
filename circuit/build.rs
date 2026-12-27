//! Says which backend feature to turn on, before a dependency fails with a less clear message.

fn main() {
    let is_on = |feature: &str| std::env::var_os(format!("CARGO_FEATURE_{feature}")).is_some();
    match (is_on("ZAKURA"), is_on("LRZ")) {
        (true, true) => println!(
            "cargo::error=zns-voting: the `zakura` and `lrz` backends are both on. To use `lrz`, \
             depend on zns-voting with `default-features = false` and `features = [\"lrz\"]`."
        ),
        (false, false) => println!(
            "cargo::error=zns-voting: no backend is on. Turn on `zakura` (the default) or `lrz`."
        ),
        _ => {}
    }
}
