//! Qualification ABI only; actual matching, evidence and decisions live in Detectr.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)] // Generated wit-bindgen ABI glue, matching Promise's maintained guest pattern.
mod component {
    wit_bindgen::generate!({ inline: "
        package detectr:specification;
        world qualification {
            export evaluate: async func(input: string) -> result<string, string>;
        }
    " });
    struct Qualification;
    impl Guest for Qualification {
        async fn evaluate(input: String) -> Result<String, String> {
            #[cfg(feature = "runtime-profiles")]
            let observation =
                detectr::observe_specification_case(input.as_bytes()).map_err(|e| e.to_string())?;
            #[cfg(not(feature = "runtime-profiles"))]
            let observation = detectr::observe_guard_specification(input.as_bytes())
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&observation).map_err(|e| e.to_string())
        }
    }
    export!(Qualification);
}
