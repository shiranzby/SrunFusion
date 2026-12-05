//! Offline EasyConnect server API contract.
//!
//! This module only plans requests and parses an allowlisted response summary.
//! It does not open sockets, send SMS, read credentials, or persist tokens.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiRoute {
    LoginAuth,
    PasswordConfig,
    PasswordLogin,
    SmsConfig,
    SmsRequestPhone,
    SmsRequestBound,
    SmsLoginPhone,
    SmsLoginBound,
    Config,
    Resources,
    Logout,
}

impl ApiRoute {
    pub fn method(self) -> HttpMethod {
        match self {
            Self::LoginAuth | Self::PasswordConfig | Self::Config | Self::Resources => {
                HttpMethod::Get
            }
            Self::PasswordLogin
            | Self::SmsConfig
            | Self::SmsRequestPhone
            | Self::SmsRequestBound
            | Self::SmsLoginPhone
            | Self::SmsLoginBound => HttpMethod::Post,
            Self::Logout => HttpMethod::Get,
        }
    }

    pub fn path(self) -> &'static str {
        match self {
            Self::LoginAuth => "/por/login_auth.csp",
            Self::PasswordConfig => "/public/psw_config",
            Self::PasswordLogin => "/por/login_psw.csp?anti_replay=1&encrypt=1",
            Self::SmsConfig => "/por/login_sms.csp",
            Self::SmsRequestPhone => "/por/get_sms.csp",
            Self::SmsRequestBound => "/por/post_sms.csp",
            Self::SmsLoginPhone => "/por/login_sms2.csp",
            Self::SmsLoginBound => "/por/login_sms1.csp",
            Self::Config => "/por/conf.csp",
            Self::Resources => "/por/rclist.csp",
            Self::Logout => "/por/logout.csp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsRouteError {
    InvalidPhone,
    InvalidCode,
    DuplicateSend,
    WrongState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsMode {
    BoundPhone,
    UserSuppliedPhone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsState {
    PasswordAccepted,
    ConfigLoaded,
    RequestSent,
    CodeSubmitted,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsFlow {
    mode: SmsMode,
    state: SmsState,
    request_count: u8,
}

impl SmsFlow {
    pub fn new(mode: SmsMode) -> Self {
        Self {
            mode,
            state: SmsState::PasswordAccepted,
            request_count: 0,
        }
    }

    pub fn mode(&self) -> SmsMode {
        self.mode
    }
    pub fn state(&self) -> SmsState {
        self.state
    }
    pub fn request_count(&self) -> u8 {
        self.request_count
    }

    pub fn load_config(&mut self) -> Result<ApiRoute, SmsRouteError> {
        if self.state != SmsState::PasswordAccepted {
            return Err(SmsRouteError::WrongState);
        }
        self.state = SmsState::ConfigLoaded;
        Ok(ApiRoute::SmsConfig)
    }

    pub fn request_code(&mut self, phone: Option<&str>) -> Result<(ApiRoute, Form), SmsRouteError> {
        if self.state != SmsState::ConfigLoaded || self.request_count != 0 {
            return Err(if self.request_count != 0 {
                SmsRouteError::DuplicateSend
            } else {
                SmsRouteError::WrongState
            });
        }
        let route = match self.mode {
            SmsMode::BoundPhone => {
                if phone.is_some() {
                    return Err(SmsRouteError::InvalidPhone);
                }
                ApiRoute::SmsRequestBound
            }
            SmsMode::UserSuppliedPhone => {
                let value = phone.ok_or(SmsRouteError::InvalidPhone)?;
                validate_phone(value)?;
                ApiRoute::SmsRequestPhone
            }
        };
        let mut form = Form::new();
        form.insert("phone_number", phone.unwrap_or(""));
        form.insert("phone_index", "0");
        self.request_count = 1;
        self.state = SmsState::RequestSent;
        Ok((route, form))
    }

    pub fn submit_code(&mut self, code: &str) -> Result<ApiRoute, SmsRouteError> {
        if self.state != SmsState::RequestSent {
            return Err(SmsRouteError::WrongState);
        }
        validate_code(code)?;
        self.state = SmsState::CodeSubmitted;
        Ok(match self.mode {
            SmsMode::BoundPhone => ApiRoute::SmsLoginBound,
            SmsMode::UserSuppliedPhone => ApiRoute::SmsLoginPhone,
        })
    }

    pub fn complete(&mut self) -> Result<(ApiRoute, ApiRoute), SmsRouteError> {
        if self.state != SmsState::CodeSubmitted {
            return Err(SmsRouteError::WrongState);
        }
        self.state = SmsState::Completed;
        Ok((ApiRoute::Config, ApiRoute::Resources))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form(BTreeMap<String, String>);

impl Form {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn insert(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_owned(), value.to_owned());
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

pub fn validate_phone(value: &str) -> Result<(), SmsRouteError> {
    if value.is_empty()
        || value.len() > 30
        || !value.bytes().all(|b| {
            b.is_ascii_digit() || b == b'+' || b == b'-' || b == b'*' || b == b'(' || b == b')'
        })
    {
        return Err(SmsRouteError::InvalidPhone);
    }
    Ok(())
}

pub fn validate_code(value: &str) -> Result<(), SmsRouteError> {
    if !(4..=8).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SmsRouteError::InvalidCode);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResponseSummary {
    pub error_code: Option<String>,
    pub result: Option<String>,
    pub next_service: Option<String>,
    pub has_message: bool,
    pub has_phone: bool,
    pub has_token: bool,
}

/// Extracts only allowlisted XML tags. Free text and all values not needed by
/// the state machine are intentionally discarded.
pub fn summarize_xml(xml: &str) -> ResponseSummary {
    let mut out = ResponseSummary::default();
    for (tag, slot) in [
        ("ErrorCode", &mut out.error_code),
        ("Result", &mut out.result),
        ("NextService", &mut out.next_service),
    ] {
        if let Some(value) = tag_value(xml, tag) {
            *slot = Some(value);
        }
    }
    out.has_message = contains_tag(xml, "Message") || contains_tag(xml, "Note");
    out.has_phone = contains_tag(xml, "USER_PHONE") || contains_tag(xml, "USERPHONE");
    out.has_token = contains_tag(xml, "TWFID") || contains_tag(xml, "TOKEN");
    out
}

fn contains_tag(xml: &str, tag: &str) -> bool {
    xml.contains(&format!("<{tag}>")) || xml.contains(&format!("<{tag} "))
}

fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let value = xml[start..end].trim();
    if value.len() > 64 || value.chars().any(|c| c == '<' || c == '>') {
        return None;
    }
    Some(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_phone_flow_uses_post_sms_and_login_sms1() {
        let mut flow = SmsFlow::new(SmsMode::BoundPhone);
        assert_eq!(flow.load_config().unwrap(), ApiRoute::SmsConfig);
        let (route, form) = flow.request_code(None).unwrap();
        assert_eq!(route, ApiRoute::SmsRequestBound);
        assert_eq!(form.get("phone_number"), Some(""));
        assert_eq!(flow.submit_code("123456").unwrap(), ApiRoute::SmsLoginBound);
        assert_eq!(
            flow.complete().unwrap(),
            (ApiRoute::Config, ApiRoute::Resources)
        );
    }

    #[test]
    fn supplied_phone_flow_uses_get_sms_and_login_sms2() {
        let mut flow = SmsFlow::new(SmsMode::UserSuppliedPhone);
        flow.load_config().unwrap();
        let (route, form) = flow.request_code(Some("13800000000")).unwrap();
        assert_eq!(route, ApiRoute::SmsRequestPhone);
        assert_eq!(form.get("phone_number"), Some("13800000000"));
        assert_eq!(flow.submit_code("1234").unwrap(), ApiRoute::SmsLoginPhone);
    }

    #[test]
    fn duplicate_send_and_invalid_code_are_rejected() {
        let mut flow = SmsFlow::new(SmsMode::BoundPhone);
        flow.load_config().unwrap();
        flow.request_code(None).unwrap();
        assert_eq!(flow.request_code(None), Err(SmsRouteError::DuplicateSend));
        assert_eq!(flow.submit_code("secret"), Err(SmsRouteError::InvalidCode));
        assert_eq!(flow.submit_code("123456"), Ok(ApiRoute::SmsLoginBound));
    }

    #[test]
    fn xml_summary_drops_free_text_and_material_values() {
        let xml = r#"<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/sms</NextService><Message>secret</Message><TWFID>abcdef</TWFID></Auth>"#;
        let out = summarize_xml(xml);
        assert_eq!(out.error_code.as_deref(), Some("1"));
        assert_eq!(out.result.as_deref(), Some("2"));
        assert_eq!(out.next_service.as_deref(), Some("auth/sms"));
        assert!(out.has_message);
        assert!(out.has_token);
        assert!(!format!("{out:?}").contains("secret"));
        assert!(!format!("{out:?}").contains("abcdef"));
    }
}
