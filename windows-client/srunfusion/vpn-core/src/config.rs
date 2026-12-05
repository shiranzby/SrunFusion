//! In-memory XML tree. Values are never included in Debug or diagnostic output.
use quick_xml::{events::Event, Reader};

#[derive(Default)]
pub struct Node {
    pub name: String,
    pub text: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Node {
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children
            .iter()
            .find(|node| node.name.eq_ignore_ascii_case(name))
    }

    pub fn find(&self, name: &str) -> Option<&Node> {
        if self.name.eq_ignore_ascii_case(name) {
            return Some(self);
        }
        self.children.iter().find_map(|node| node.find(name))
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.attribute(name)
            .or_else(|| self.child(name).map(|node| node.text.trim()))
            .filter(|value| !value.is_empty())
    }
}

pub fn parse(xml: &[u8]) -> Result<Node, &'static str> {
    if xml.len() > 2 * 1024 * 1024 {
        return Err("configuration exceeds byte limit");
    }
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut stack = vec![Node::default()];
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(event @ (Event::Start(_) | Event::Empty(_))) => {
                let is_empty = matches!(event, Event::Empty(_));
                let tag = match event {
                    Event::Start(tag) | Event::Empty(tag) => tag,
                    _ => unreachable!(),
                };
                let node = Node {
                    name: tag
                        .name()
                        .as_ref()
                        .rsplit(':')
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                    text: String::new(),
                    attributes: tag
                        .attributes()
                        .map(|attribute| {
                            let attribute = attribute.map_err(|_| "invalid XML attribute")?;
                            let value = quick_xml::escape::unescape(attribute.value.as_ref())
                                .map_err(|_| "invalid XML entity")?
                                .into_owned();
                            Ok((attribute.key.as_ref().to_owned(), value))
                        })
                        .collect::<Result<_, &'static str>>()?,
                    children: Vec::new(),
                };
                if stack.len() > 64 {
                    return Err("configuration XML is too deep");
                }
                if is_empty {
                    stack.last_mut().unwrap().children.push(node);
                } else {
                    stack.push(node);
                }
            }
            Ok(Event::Text(text)) => {
                let value =
                    quick_xml::escape::unescape(text.as_ref()).map_err(|_| "invalid XML entity")?;
                stack.last_mut().unwrap().text.push_str(&value);
            }
            Ok(Event::CData(text)) => stack.last_mut().unwrap().text.push_str(text.as_ref()),
            Ok(Event::End(_)) => {
                if stack.len() <= 1 {
                    return Err("unexpected XML closing element");
                }
                let node = stack.pop().unwrap();
                stack.last_mut().unwrap().children.push(node);
            }
            Ok(Event::Eof) => break,
            Err(_) => return Err("invalid configuration XML"),
            _ => {}
        }
        buffer.clear();
    }
    if stack.len() != 1 || stack[0].children.len() != 1 {
        return Err("incomplete configuration XML");
    }
    Ok(stack.pop().unwrap().children.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_named_material_and_cdata() {
        let node = parse(br#"<Config><Other sslctx="AB12"/><SSLEigenvalue L3VPN="L3IP"/><Dns><dnsserver><![CDATA[10.1.1.1;10.1.1.2]]></dnsserver></Dns></Config>"#).unwrap();
        assert_eq!(node.child("Other").unwrap().value("sslctx"), Some("AB12"));
        assert_eq!(
            node.child("SSLEigenvalue").unwrap().value("L3VPN"),
            Some("L3IP")
        );
        assert_eq!(
            node.child("Dns").unwrap().value("dnsserver"),
            Some("10.1.1.1;10.1.1.2")
        );
        assert!(node
            .child("SSLEigenvalue")
            .unwrap()
            .value("sslctx")
            .is_none());
    }
    #[test]
    fn rejects_incomplete_xml() {
        assert!(parse(b"<Config><Other sslctx=\"AB12\"/>").is_err());
    }
}
