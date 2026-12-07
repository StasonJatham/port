use roxmltree::{Document, Node, ParsingOptions};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

mod native;

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_NODES: u32 = 500_000;
const MAX_DEPTH: usize = 64;
const STANDARD_DOCTYPE: &str = "<!DOCTYPE nmaprun>";

pub fn write(input: impl Read, out: impl Write, json: bool) -> io::Result<()> {
    let mut source = String::new();
    input.take(MAX_BYTES + 1).read_to_string(&mut source)?;
    if source.len() as u64 > MAX_BYTES {
        return Err(invalid("Nmap reports may contain at most 16 MiB"));
    }

    match parse(&source) {
        Ok(document) => return write_document(&document, out, json),
        Err(roxmltree::Error::DtdDetected) => {}
        Err(error) => return Err(invalid(format!("invalid Nmap XML: {error}"))),
    }
    let Some(start) = source.find(STANDARD_DOCTYPE) else {
        return Err(invalid(
            "unsupported document type declaration in Nmap report",
        ));
    };
    source.replace_range(start..start + STANDARD_DOCTYPE.len(), "");
    let document = parse(&source).map_err(|error| invalid(format!("invalid Nmap XML: {error}")))?;
    write_document(&document, out, json)
}

fn parse(source: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        source,
        ParsingOptions {
            nodes_limit: MAX_NODES,
            ..ParsingOptions::default()
        },
    )
}

fn write_document(document: &Document<'_>, mut out: impl Write, json: bool) -> io::Result<()> {
    let root = document.root_element();
    if !root.has_tag_name("nmaprun")
        || root
            .attribute("scanner")
            .is_some_and(|scanner| scanner != "nmap")
    {
        return Err(invalid("expected an Nmap XML report"));
    }
    if root
        .descendants()
        .any(|node| node.ancestors().nth(MAX_DEPTH).is_some())
    {
        return Err(invalid("Nmap report nesting exceeds 64 levels"));
    }

    if json {
        serde_json::to_writer(
            &mut out,
            &Report {
                schema_version: 1,
                source: "nmap",
                report: Element(root),
            },
        )?;
        writeln!(out)
    } else {
        native::write(root, out)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[derive(Serialize)]
struct Report<'a, 'input> {
    schema_version: u8,
    source: &'static str,
    report: Element<'a, 'input>,
}

struct Element<'a, 'input>(Node<'a, 'input>);

#[derive(Serialize)]
#[serde(untagged)]
enum Content<'a, 'input> {
    Element(Element<'a, 'input>),
    Text(&'a str),
}

impl Serialize for Element<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct ElementView<'a, 'input> {
            name: &'a str,
            #[serde(skip_serializing_if = "BTreeMap::is_empty")]
            attributes: BTreeMap<&'a str, &'a str>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            content: Vec<Content<'a, 'input>>,
        }

        let node = self.0;
        let name = node.tag_name().name();
        let attributes = node
            .attributes()
            .filter(|attribute| name != "nmaprun" || attribute.name() != "args")
            .map(|attribute| (attribute.name(), attribute.value()))
            .collect();
        let contains_elements = node.children().any(|child| child.is_element());
        let content = node
            .children()
            .filter_map(|child| {
                if child.is_element() {
                    Some(Content::Element(Element(child)))
                } else if child.is_text() {
                    child
                        .text()
                        .filter(|text| !contains_elements || !text.trim().is_empty())
                        .map(Content::Text)
                } else {
                    None
                }
            })
            .collect();
        ElementView {
            name,
            attributes,
            content,
        }
        .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_nmap_script_results_and_service_metadata() {
        let input = br#"<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="private"/>
"#;
        let mut output = Vec::new();
        write(input.as_slice(), &mut output, true).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["source"], "nmap");
        assert!(json["report"]["attributes"].get("args").is_none());

        let input = br#"<nmaprun><host><ports><port protocol="tcp" portid="8080">
<state state="open"/><service name="http" product="Fixture" version="2.5">
<cpe>cpe:/a:example:fixture:2.5</cpe></service>
<script id="fixture" output="A &amp; B&#10;next"><table key="results">
<elem key="message"><![CDATA[A < B]]></elem></table></script>
</port></ports></host></nmaprun>"#;
        output.clear();
        write(input.as_slice(), &mut output, true).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let port = &json["report"]["content"][0]["content"][0]["content"][0];
        assert_eq!(port["attributes"]["portid"], "8080");
        assert_eq!(port["content"][1]["attributes"]["version"], "2.5");
        let script = &port["content"][2];
        assert_eq!(script["attributes"]["output"], "A & B\nnext");
        assert_eq!(script["content"][0]["content"][0]["content"][0], "A < B");
    }

    #[test]
    fn rejects_non_reports_entities_and_excessive_depth_before_writing() {
        let deep = format!(
            "<nmaprun>{}{}</nmaprun>",
            "<table>".repeat(65),
            "</table>".repeat(65)
        );
        for input in [
            "<html/>",
            "<nmaprun><host>",
            "<!DOCTYPE nmaprun [<!ENTITY x SYSTEM 'file:///unreadable'>]><nmaprun>&x;</nmaprun>",
            &deep,
        ] {
            let mut output = Vec::new();
            assert!(write(input.as_bytes(), &mut output, true).is_err());
            assert!(output.is_empty());
        }
    }
}
