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

struct Attributes<'a>(&'a [(&'a str, &'a str)]);

impl Serialize for Attributes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.0
                .chunk_by(|a, b| a.0 == b.0)
                .map(|group| group[group.len() - 1]),
        )
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Content<'a, 'input> {
    Element(Element<'a, 'input>),
    Text(&'a str),
}

struct Contents<'a, 'input> {
    node: Node<'a, 'input>,
    contains_elements: bool,
}

impl<'a, 'input> Contents<'a, 'input> {
    fn iter(&self) -> impl Iterator<Item = Content<'a, 'input>> + use<'a, 'input> {
        let contains_elements = self.contains_elements;
        self.node.children().filter_map(move |child| {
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
    }

    fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl Serialize for Contents<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl Serialize for Element<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct ElementView<'a, 'input, A> {
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            attributes: Option<A>,
            #[serde(skip_serializing_if = "Contents::is_empty")]
            content: Contents<'a, 'input>,
        }

        let node = self.0;
        let name = node.tag_name().name();
        let attributes = || {
            node.attributes()
                .filter(|attribute| name != "nmaprun" || attribute.name() != "args")
                .map(|attribute| (attribute.name(), attribute.value()))
        };
        let content = Contents {
            node,
            contains_elements: node.children().any(|child| child.is_element()),
        };
        let mut inline = [("", ""); 8];
        if node.attributes().len() <= inline.len() {
            let mut used = 0;
            for (index, entry) in attributes().enumerate() {
                inline[index] = entry;
                used = index + 1;
            }
            let entries = &mut inline[..used];
            entries.sort_by_key(|entry| entry.0);
            ElementView {
                name,
                attributes: (!entries.is_empty()).then_some(Attributes(entries)),
                content,
            }
            .serialize(serializer)
        } else {
            let entries: BTreeMap<_, _> = attributes().collect();
            ElementView {
                name,
                attributes: (!entries.is_empty()).then_some(entries),
                content,
            }
            .serialize(serializer)
        }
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
    fn preserves_json_attribute_order_and_mixed_content() {
        let input = br#"<nmaprun xmlns:p="urn:p" xmlns:q="urn:q" args="omit">
<small z="z" p:id="first" q:id="last" a="a"> start <item/>
<!-- omit --><tail> </tail><![CDATA[ end]]></small>
<large z="z" h="h" g="g" f="f" e="e" d="d" c="c" b="b" a="a" p:id="first" q:id="last"/>
</nmaprun>"#;
        let mut output = Vec::new();
        write(input.as_slice(), &mut output, true).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                r#"{"schema_version":1,"source":"nmap","report":{"name":"nmaprun","content":["#,
                r#"{"name":"small","attributes":{"a":"a","id":"last","z":"z"},"content":[" start ",{"name":"item"},{"name":"tail","content":[" "]}," end"]},"#,
                r#"{"name":"large","attributes":{"a":"a","b":"b","c":"c","d":"d","e":"e","f":"f","g":"g","h":"h","id":"last","z":"z"}}]}}"#,
                "\n"
            )
        );

        let hidden = (0..10)
            .map(|index| format!(r#" xmlns:p{index}="urn:{index}" p{index}:args="omit""#))
            .collect::<String>();
        let input = format!("<nmaprun{hidden}/>");
        let mut output = Vec::new();
        write(input.as_bytes(), &mut output, true).unwrap();
        assert_eq!(
            output,
            b"{\"schema_version\":1,\"source\":\"nmap\",\"report\":{\"name\":\"nmaprun\"}}\n"
        );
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
