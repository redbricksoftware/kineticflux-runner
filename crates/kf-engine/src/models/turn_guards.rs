use crate::models::types::{ModelClientError, ModelMessage, ModelToolCall, ModelUsage, StopReason};

pub const LLM_REFUSED: &str = "LLM_REFUSED";
pub const LLM_SCHEMA_NOT_MET: &str = "LLM_SCHEMA_NOT_MET";
pub const LLM_OUTPUT_TRUNCATED: &str = "LLM_OUTPUT_TRUNCATED";
pub const LLM_IMAGES_UNSUPPORTED: &str = "LLM_IMAGES_UNSUPPORTED";
pub const IMAGES_UNSUPPORTED_MESSAGE: &str =
    "Images cannot be sent to a language model yet, so the request was not sent. Remove the images from the message and run the step again.";

/// Rejects messages carrying image parts until multimodal translation is implemented.
pub fn assert_no_images(messages: &[ModelMessage], provider: &str) -> Result<(), ModelClientError> {
    if messages.iter().any(|m| m.images.as_ref().is_some_and(|v| !v.is_empty())) {
        return Err(ModelClientError::new(IMAGES_UNSUPPORTED_MESSAGE, provider, None)
            .with_code(LLM_IMAGES_UNSUPPORTED)
            .with_retryable(false));
    }
    Ok(())
}

pub fn is_unusable_answer(err: &ModelClientError) -> bool {
    matches!(err.code.as_str(), LLM_REFUSED | LLM_SCHEMA_NOT_MET | LLM_OUTPUT_TRUNCATED)
}

#[derive(Debug, Clone)]
pub struct AnswerSource<'a> {
    pub label: &'a str,
    pub provider: &'a str,
    pub usage: ModelUsage,
}

pub fn refusal_error(from: &AnswerSource<'_>, detail: Option<&str>) -> ModelClientError {
    let suffix = match detail {
        Some(d) if !d.is_empty() => format!(" ({d})"),
        _ => String::new(),
    };
    ModelClientError::new(
        format!(
            "{} declined to answer this request{suffix}. Change the prompt or the input and run the step again.",
            from.label
        ),
        from.provider,
        None,
    )
    .with_code(LLM_REFUSED)
    .with_retryable(false)
    .with_usage(from.usage.clone())
}

pub fn schema_not_met_error(from: &AnswerSource<'_>) -> ModelClientError {
    ModelClientError::new(
        format!(
            "{} could not produce output that matches the schema. Check that the prompt and the schema ask for the same fields.",
            from.label
        ),
        from.provider,
        None,
    )
    .with_code(LLM_SCHEMA_NOT_MET)
    .with_retryable(false)
    .with_usage(from.usage.clone())
}

pub fn truncated_error(from: &AnswerSource<'_>) -> ModelClientError {
    ModelClientError::new(
        format!(
            "{} reached the output token limit before it finished an answer. Raise \"Max Tokens\" on the Language Model step; the model's reasoning counts towards it.",
            from.label
        ),
        from.provider,
        None,
    )
    .with_code(LLM_OUTPUT_TRUNCATED)
    .with_retryable(false)
    .with_usage(from.usage.clone())
}

pub fn assert_answered(
    text: Option<&str>,
    _tool_calls: &[ModelToolCall],
    stop_reason: StopReason,
    from: &AnswerSource<'_>,
) -> Result<(), ModelClientError> {
    if stop_reason == StopReason::MaxTokens && text.unwrap_or("").is_empty() {
        return Err(truncated_error(from));
    }
    Ok(())
}
