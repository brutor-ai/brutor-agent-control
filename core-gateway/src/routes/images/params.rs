// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The caller's image parameters, as each image provider is sent them.
//!
//! A parameter is never removed silently. Each one the caller sets (`size`,
//! `quality`, `style`, `n`) is sent as it came, translated to the provider's
//! own field (declared in [`ImageProvider::translated`]), or refused with
//! `400 unsupported_parameter`. It is left out only where its value has no
//! effect (`auto`, or the one quality tier a model has) or the gateway, not
//! the caller, chose it (the default size). The guard at the bottom drives
//! every provider with every parameter and holds each to this.
//!
//! The administrator's dropped parameters still apply: to the caller's names
//! before the translation, and to the provider's after it.

use serde_json::{Map, Value, json};

use super::{aspect_for_size, gemini_image_body, jsonb_string_array, parse_size_wh};
use crate::models::db::LlmModel;
use crate::services::llm_adapter::UnsupportedParameter;
use crate::services::providers::remove_operator_dropped;

/// The size the gateway asks for when the caller names none: `1024x1024`, or
/// the first size of a model whose whitelist does not hold it (a model sized
/// in tiers, `1K`/`2K`/`4K`, would otherwise refuse every request that left
/// the size out).
pub(super) const DEFAULT_SIZE: &str = "1024x1024";

/// An image provider the route dispatches to. The dispatch matches on this,
/// so a new provider cannot be added without the guard below driving it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ImageProvider {
    OpenAi,
    Fal,
    Replicate,
    Stability,
    Google,
}

impl ImageProvider {
    /// Every provider, for the guard.
    #[cfg(test)]
    pub(super) const ALL: [ImageProvider; 5] = [
        ImageProvider::OpenAi,
        ImageProvider::Fal,
        ImageProvider::Replicate,
        ImageProvider::Stability,
        ImageProvider::Google,
    ];

    /// The provider of a model row's `provider`, if it generates images.
    pub(super) fn of(provider: &str) -> Option<Self> {
        match provider.to_ascii_lowercase().as_str() {
            "openai" => Some(Self::OpenAi),
            "fal" | "fal_ai" | "fal-ai" => Some(Self::Fal),
            "replicate" => Some(Self::Replicate),
            "stability" | "stability_ai" | "stability-ai" => Some(Self::Stability),
            "gemini" | "google" | "google_ai" => Some(Self::Google),
            _ => None,
        }
    }

    /// The caller parameters this provider is sent under its own fields:
    /// `(parameter, JSON pointers in the provider's body any of which carries
    /// it)`. `n` on a provider that makes one image per call is carried by
    /// the number of calls ([`ImageCall::calls`]). The guard below holds
    /// each builder to it.
    #[cfg(test)]
    pub(super) fn translated(self) -> &'static [(&'static str, &'static [&'static str])] {
        match self {
            Self::OpenAi => &[],
            Self::Fal => &[
                ("size", &["/image_size", "/resolution"]),
                ("n", &["/num_images"]),
            ],
            Self::Replicate => &[
                ("size", &["/input/width", "/input/resolution"]),
                ("n", &["/input/num_outputs"]),
            ],
            Self::Stability => &[("size", &["/aspect_ratio"]), ("style", &["/style_preset"])],
            Self::Google => &[("size", &["/generationConfig/imageConfig/imageSize"])],
        }
    }
}

/// The caller's parameters for one model, after the defaults and the
/// administrator's dropped parameters.
#[derive(Debug, Clone)]
pub(super) struct ImageParams {
    pub prompt: String,
    pub n: u32,
    pub size: String,
    /// Whether the caller named the size (false: the gateway's default).
    pub size_from_caller: bool,
    pub quality: Option<String>,
    pub style: Option<String>,
}

impl ImageParams {
    /// `size`, `quality` and `style` as the caller sent them, for `model`.
    pub(super) fn for_model(
        model: &LlmModel,
        prompt: &str,
        n: i32,
        size: Option<&str>,
        quality: Option<&str>,
        style: Option<&str>,
    ) -> Self {
        // The administrator's list names the caller's parameters (as on
        // chat): a dropped one is as if the caller had not sent it.
        let mut named = Map::new();
        for (k, v) in [("size", size), ("quality", quality), ("style", style)] {
            if let Some(v) = v {
                named.insert(k.into(), json!(v));
            }
        }
        remove_operator_dropped(&mut named, model);
        let take = |k: &str| named.get(k).and_then(Value::as_str).map(String::from);
        let caller_size = take("size");
        Self {
            prompt: prompt.to_string(),
            n: n.max(1) as u32,
            size_from_caller: caller_size.is_some(),
            size: caller_size.unwrap_or_else(|| default_size(model)),
            quality: take("quality"),
            style: take("style"),
        }
    }
}

/// [`DEFAULT_SIZE`], or the model's first size where its whitelist lacks it.
pub(super) fn default_size(model: &LlmModel) -> String {
    match jsonb_string_array(&model.supported_image_sizes) {
        Some(sizes) if !sizes.is_empty() && !sizes.iter().any(|s| s == DEFAULT_SIZE) => {
            sizes[0].clone()
        }
        _ => DEFAULT_SIZE.to_string(),
    }
}

/// What one provider is sent: the body (Stability's multipart fields as an
/// object of strings), and how many times (one image per call).
#[derive(Debug, Clone)]
pub(super) struct ImageCall {
    pub body: Map<String, Value>,
    pub calls: u32,
}

/// `params` as `provider`'s request for `model`, or the parameter it cannot
/// take.
pub(super) fn image_call(
    provider: ImageProvider,
    model: &LlmModel,
    params: &ImageParams,
) -> Result<ImageCall, UnsupportedParameter> {
    let mut call = match provider {
        ImageProvider::OpenAi => openai(model, params)?,
        ImageProvider::Fal => fal(model, params)?,
        ImageProvider::Replicate => replicate(model, params)?,
        ImageProvider::Stability => stability(model, params)?,
        ImageProvider::Google => google(model, params)?,
    };
    remove_operator_dropped(&mut call.body, model);
    Ok(call)
}

/// A size of `1K`/`2K`/`4K`: the tiers Gemini's image models are sized in.
fn size_tier(size: &str) -> Option<&'static str> {
    match size {
        "1K" => Some("1K"),
        "2K" => Some("2K"),
        "4K" => Some("4K"),
        _ => None,
    }
}

/// `auto` asks for the provider's own choice, which is what leaving the size
/// out gets.
fn size_is_inert(size: &str) -> bool {
    size.eq_ignore_ascii_case("auto")
}

/// A size this provider has no field for: refused if the caller chose it,
/// left out if the gateway did (or it is `auto`).
fn size_unsupported(
    model: &LlmModel,
    p: &ImageParams,
    takes: &str,
) -> Result<(), UnsupportedParameter> {
    if !p.size_from_caller || size_is_inert(&p.size) {
        return Ok(());
    }
    Err(UnsupportedParameter::new(
        "size",
        model,
        &format!("the provider takes {takes}, not {:?}", p.size),
    ))
}

/// A quality this provider has no field for: left out where it has no
/// effect (`auto`, or the model's one quality tier), refused otherwise.
fn quality_unsupported(model: &LlmModel, p: &ImageParams) -> Result<(), UnsupportedParameter> {
    let Some(q) = p.quality.as_deref() else {
        return Ok(());
    };
    let sole_tier = jsonb_string_array(&model.supported_image_qualities)
        .is_some_and(|tiers| tiers.len() == 1 && tiers[0] == q);
    if q.eq_ignore_ascii_case("auto") || sole_tier {
        return Ok(());
    }
    Err(UnsupportedParameter::new(
        "quality",
        model,
        "the provider has no quality setting",
    ))
}

fn style_unsupported(
    model: &LlmModel,
    p: &ImageParams,
    why: &str,
) -> Result<(), UnsupportedParameter> {
    match p.style {
        Some(_) => Err(UnsupportedParameter::new("style", model, why)),
        None => Ok(()),
    }
}

/// OpenAI's image models. The GPT Image family answers base64 always and
/// takes no `response_format` and no `style`; DALL·E 3 takes both, DALL·E 2
/// no `style`. Any other model of the provider (an OpenAI-compatible server)
/// is sent what the caller set.
fn openai(model: &LlmModel, p: &ImageParams) -> Result<ImageCall, UnsupportedParameter> {
    let name = model
        .model_name
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let gpt_image = name.starts_with("gpt-image") || name.starts_with("chatgpt-image");
    let mut body = Map::new();
    body.insert("model".into(), json!(model.model_name));
    body.insert("prompt".into(), json!(p.prompt));
    body.insert("n".into(), json!(p.n));
    body.insert("size".into(), json!(p.size));
    if !gpt_image {
        // The bytes, not OpenAI's short-lived URL. The GPT Image models
        // answer base64 without being asked and refuse the field.
        body.insert("response_format".into(), json!("b64_json"));
    }
    if let Some(q) = &p.quality {
        body.insert("quality".into(), json!(q));
    }
    if let Some(style) = &p.style {
        if gpt_image || name.starts_with("dall-e-2") {
            return Err(UnsupportedParameter::new(
                "style",
                model,
                "of OpenAI's image models only DALL·E 3 takes a style",
            ));
        }
        body.insert("style".into(), json!(style));
    }
    Ok(ImageCall { body, calls: 1 })
}

/// fal's text-to-image apps: `image_size` (`{width, height}` or one of fal's
/// named sizes), `resolution` for the models sized in tiers, `num_images`.
/// A style is sent to the apps the row says take one (`style_presets`).
fn fal(model: &LlmModel, p: &ImageParams) -> Result<ImageCall, UnsupportedParameter> {
    let mut body = Map::new();
    body.insert("prompt".into(), json!(p.prompt));
    if let Some(tier) = size_tier(&p.size) {
        body.insert("resolution".into(), json!(tier));
    } else if !size_is_inert(&p.size) {
        body.insert("image_size".into(), super::parse_size_for_fal(&p.size));
    }
    body.insert("num_images".into(), json!(p.n));
    // The answer in the response, not a queued request id.
    body.insert("sync_mode".into(), json!(true));
    quality_unsupported(model, p)?;
    if let Some(style) = &p.style {
        let takes_style = model
            .capabilities
            .as_ref()
            .and_then(|c| c.get("style_presets"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !takes_style {
            return Err(UnsupportedParameter::new(
                "style",
                model,
                "the model takes no style (its row does not say `style_presets`)",
            ));
        }
        body.insert("style".into(), json!(style));
    }
    Ok(ImageCall { body, calls: 1 })
}

/// Replicate predictions: `width`/`height`, `resolution` for the models sized
/// in tiers, `num_outputs` for more than one image.
fn replicate(model: &LlmModel, p: &ImageParams) -> Result<ImageCall, UnsupportedParameter> {
    let mut input = Map::new();
    input.insert("prompt".into(), json!(p.prompt));
    if p.n > 1 {
        input.insert("num_outputs".into(), json!(p.n));
    }
    match (parse_size_wh(&p.size), size_tier(&p.size)) {
        ((Some(w), Some(h)), _) => {
            input.insert("width".into(), json!(w));
            input.insert("height".into(), json!(h));
        }
        (_, Some(tier)) => {
            input.insert("resolution".into(), json!(tier));
        }
        _ => size_unsupported(model, p, "WIDTHxHEIGHT or 1K/2K/4K")?,
    }
    quality_unsupported(model, p)?;
    style_unsupported(
        model,
        p,
        "Replicate's image models take no common style field",
    )?;
    let mut body = Map::new();
    body.insert("input".into(), Value::Object(input));
    Ok(ImageCall { body, calls: 1 })
}

/// Stability's v2beta form: the size as the nearest `aspect_ratio`, the style
/// as `style_preset`, one image per call.
fn stability(model: &LlmModel, p: &ImageParams) -> Result<ImageCall, UnsupportedParameter> {
    let mut body = Map::new();
    body.insert("prompt".into(), json!(p.prompt));
    body.insert("output_format".into(), json!("png"));
    match aspect_for_size(&p.size) {
        Some(aspect) => {
            body.insert("aspect_ratio".into(), json!(aspect));
        }
        None => size_unsupported(model, p, "WIDTHxHEIGHT (sent as an aspect ratio)")?,
    }
    quality_unsupported(model, p)?;
    if let Some(style) = &p.style {
        body.insert("style_preset".into(), json!(style));
    }
    Ok(ImageCall { body, calls: p.n })
}

/// Gemini's `generateContent`: the size as `imageConfig` (aspect ratio and
/// tier, or the tier alone), one image per call.
fn google(model: &LlmModel, p: &ImageParams) -> Result<ImageCall, UnsupportedParameter> {
    let mut body = gemini_image_body(&p.prompt, &p.size);
    if let Some(tier) = size_tier(&p.size) {
        body["generationConfig"]["imageConfig"] = json!({ "imageSize": tier });
    } else if body["generationConfig"]["imageConfig"]
        .as_object()
        .is_some_and(Map::is_empty)
    {
        size_unsupported(model, p, "WIDTHxHEIGHT or 1K/2K/4K")?;
    }
    quality_unsupported(model, p)?;
    style_unsupported(model, p, "Gemini's image models take no style")?;
    let Value::Object(body) = body else {
        unreachable!("gemini_image_body is an object")
    };
    Ok(ImageCall { body, calls: p.n })
}

#[cfg(test)]
mod guard {
    //! Guard: no image provider drops a caller's parameter silently.
    //!
    //! Every provider, for a model of each kind it serves, is given every
    //! image parameter, one at a time, at a value the caller chose. It must
    //! send it (the key is in the body), translate it (a declared pointer the
    //! body has, or `n` calls), or refuse it naming that parameter. Leaving
    //! it out is allowed only for a value with no effect. The same size
    //! filled in by the gateway must never fail a request.

    use super::*;
    use crate::services::llm_adapter::make_test_model;

    /// `(provider, model name, quality tiers, capabilities)`.
    fn models() -> Vec<(ImageProvider, LlmModel)> {
        let row = |provider: &str, name: &str, tiers: Option<Value>, caps: Option<Value>| {
            let mut m = make_test_model(provider, name);
            m.supported_image_qualities = tiers;
            m.capabilities = caps;
            m
        };
        let one_tier = Some(json!(["standard"]));
        vec![
            (
                ImageProvider::OpenAi,
                row(
                    "openai",
                    "gpt-image-2.6-flare",
                    Some(json!(["low", "high", "auto"])),
                    None,
                ),
            ),
            (ImageProvider::OpenAi, row("openai", "dall-e-3", None, None)),
            (ImageProvider::OpenAi, row("openai", "dall-e-2", None, None)),
            (
                ImageProvider::OpenAi,
                row("openai", "some-compatible-model", None, None),
            ),
            (
                ImageProvider::Fal,
                row("fal", "fal-ai/flux-2-pro", one_tier.clone(), None),
            ),
            (
                ImageProvider::Fal,
                row(
                    "fal",
                    "fal-ai/recraft/v3/text-to-image",
                    one_tier.clone(),
                    Some(json!({"style_presets": true})),
                ),
            ),
            (
                ImageProvider::Fal,
                row("fal", "fal-ai/nano-banana-2", None, None),
            ),
            (
                ImageProvider::Replicate,
                row(
                    "replicate",
                    "black-forest-labs/flux-schnell",
                    one_tier.clone(),
                    None,
                ),
            ),
            (
                ImageProvider::Replicate,
                row("replicate", "google/nano-banana-2.1", None, None),
            ),
            (
                ImageProvider::Stability,
                row("stability", "stability/sd3.5-large", one_tier, None),
            ),
            (
                ImageProvider::Google,
                row("gemini", "gemini-nano-banana-2.1", None, None),
            ),
        ]
    }

    /// `(parameter, a value the caller chose)`.
    fn samples() -> Vec<(&'static str, &'static str)> {
        vec![
            ("size", "1792x1024"),
            ("size", "2K"),
            ("size", "square_hd"),
            ("size", "auto"),
            ("quality", "high"),
            ("quality", "standard"),
            ("quality", "auto"),
            ("style", "vivid"),
            ("n", "3"),
        ]
    }

    fn params(model: &LlmModel, param: &str, value: &str, from_caller: bool) -> ImageParams {
        let mut p = ImageParams::for_model(model, "a red apple", 1, None, None, None);
        match param {
            "size" => {
                p.size = value.to_string();
                p.size_from_caller = from_caller;
            }
            "quality" => p.quality = Some(value.to_string()),
            "style" => p.style = Some(value.to_string()),
            "n" => p.n = value.parse().unwrap(),
            _ => unreachable!(),
        }
        p
    }

    /// The value has no effect: `auto`, or the model's one quality tier.
    fn inert(model: &LlmModel, param: &str, value: &str) -> bool {
        value == "auto"
            || (param == "quality"
                && jsonb_string_array(&model.supported_image_qualities)
                    .is_some_and(|t| t == [value.to_string()]))
    }

    fn judge(
        provider: ImageProvider,
        model: &LlmModel,
        param: &str,
        value: &str,
    ) -> Result<(), String> {
        let case = format!("{provider:?}/{} `{param}` = {value}", model.model_name);
        match image_call(provider, model, &params(model, param, value, true)) {
            Err(e) if e.param == param => Ok(()),
            Err(e) => Err(format!("{case}: refused for another parameter: {e}")),
            Ok(call) => {
                let body = Value::Object(call.body.clone());
                let sent = call.body.contains_key(param);
                let mapped = provider
                    .translated()
                    .iter()
                    .filter(|(p, _)| *p == param)
                    .flat_map(|(_, ptrs)| ptrs.iter())
                    .any(|ptr| body.pointer(ptr).is_some());
                let fanned_out = param == "n" && call.calls.to_string() == value;
                if sent || mapped || fanned_out || inert(model, param, value) {
                    Ok(())
                } else {
                    Err(format!(
                        "{case}: dropped silently (not sent, not translated, not refused): {body}"
                    ))
                }
            }
        }
    }

    #[test]
    fn no_image_provider_drops_a_callers_parameter_silently() {
        let mut failures = Vec::new();
        for (provider, model) in models() {
            for (param, value) in samples() {
                if let Err(f) = judge(provider, &model, param, value) {
                    failures.push(f);
                }
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn every_image_provider_is_driven_by_the_guard() {
        let driven: Vec<ImageProvider> = models().into_iter().map(|(p, _)| p).collect();
        for p in ImageProvider::ALL {
            assert!(driven.contains(&p), "{p:?} is not driven by the guard");
        }
    }

    #[test]
    fn a_size_the_gateway_chose_never_fails_a_request() {
        let mut failures = Vec::new();
        for (provider, model) in models() {
            for (param, value) in samples().into_iter().filter(|(p, _)| *p == "size") {
                if let Err(e) = image_call(provider, &model, &params(&model, param, value, false)) {
                    failures.push(format!(
                        "{provider:?}/{} size {value}: {e}",
                        model.model_name
                    ));
                }
            }
            let p = ImageParams::for_model(&model, "a red apple", 1, None, None, None);
            if let Err(e) = image_call(provider, &model, &p) {
                failures.push(format!(
                    "{provider:?}/{} default size: {e}",
                    model.model_name
                ));
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn a_translation_a_provider_declares_is_one_it_makes() {
        let mut failures = Vec::new();
        for provider in ImageProvider::ALL {
            for (param, pointers) in provider.translated() {
                let produced =
                    models()
                        .into_iter()
                        .filter(|(p, _)| *p == provider)
                        .any(|(_, model)| {
                            samples()
                                .into_iter()
                                .filter(|(p, _)| p == param)
                                .any(|(_, value)| {
                                    image_call(
                                        provider,
                                        &model,
                                        &params(&model, param, value, true),
                                    )
                                    .is_ok_and(|c| {
                                        let body = Value::Object(c.body);
                                        pointers.iter().any(|ptr| body.pointer(ptr).is_some())
                                    })
                                })
                        });
                if !produced {
                    failures.push(format!(
                        "{provider:?}: `{param}` → {pointers:?} never produced"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn gpt_image_models_are_sent_no_response_format_and_refuse_a_style() {
        let m = make_test_model("openai", "gpt-image-2.6-flare");
        let p = ImageParams::for_model(&m, "x", 1, None, None, None);
        let call = image_call(ImageProvider::OpenAi, &m, &p).unwrap();
        assert!(
            !call.body.contains_key("response_format"),
            "{:?}",
            call.body
        );
        let p = ImageParams::for_model(&m, "x", 1, None, None, Some("vivid"));
        let e = image_call(ImageProvider::OpenAi, &m, &p).unwrap_err();
        assert_eq!(e.param, "style");
        assert_eq!(e.body()["error"]["code"], "unsupported_parameter");
    }

    #[test]
    fn dall_e_3_is_sent_its_style_and_asked_for_base64() {
        let m = make_test_model("openai", "dall-e-3");
        let p = ImageParams::for_model(&m, "x", 1, None, Some("hd"), Some("natural"));
        let call = image_call(ImageProvider::OpenAi, &m, &p).unwrap();
        assert_eq!(call.body["style"], "natural");
        assert_eq!(call.body["quality"], "hd");
        assert_eq!(call.body["response_format"], "b64_json");
    }

    #[test]
    fn a_model_sized_in_tiers_defaults_to_its_first_tier() {
        let mut m = make_test_model("gemini", "gemini-nano-banana-2.1");
        m.supported_image_sizes = Some(json!(["1K", "2K", "4K"]));
        let p = ImageParams::for_model(&m, "x", 1, None, None, None);
        assert_eq!(p.size, "1K");
        assert!(!p.size_from_caller);
        let call = image_call(ImageProvider::Google, &m, &p).unwrap();
        assert_eq!(
            Value::Object(call.body)["generationConfig"]["imageConfig"],
            json!({"imageSize": "1K"})
        );
        let mut wxh = make_test_model("openai", "gpt-image-2.6-flare");
        wxh.supported_image_sizes = Some(json!(["1536x1024", "1024x1024"]));
        assert_eq!(default_size(&wxh), DEFAULT_SIZE);
    }

    #[test]
    fn an_administrators_dropped_parameter_is_as_if_unsent() {
        let mut m = make_test_model("openai", "gpt-image-2.6-flare");
        m.additional_drop_params = Some(json!(["style"]));
        let p = ImageParams::for_model(&m, "x", 1, None, None, Some("vivid"));
        assert_eq!(p.style, None);
        assert!(image_call(ImageProvider::OpenAi, &m, &p).is_ok());
    }
}
