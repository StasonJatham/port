use crate::report::display_safe;
use roxmltree::Node;
use std::io::{self, Write};

pub(super) fn write(root: Node<'_, '_>, mut out: impl Write) -> io::Result<()> {
    line(
        &mut out,
        "Saved Nmap report",
        root,
        &["version", "startstr"],
    )?;
    for scope in children(root, "prescript") {
        scripts(&mut out, scope, "", "Pre-scan script")?;
    }
    for host in children(root, "host") {
        writeln!(out)?;
        write_host(&mut out, host)?;
    }
    for scope in children(root, "postscript") {
        scripts(&mut out, scope, "", "Post-scan script")?;
    }
    if let Some(stats) = children(root, "runstats").next() {
        writeln!(out)?;
        if let Some(finished) = children(stats, "finished").next() {
            line(
                &mut out,
                "Finished",
                finished,
                &["timestr", "elapsed", "exit", "errormsg"],
            )?;
        }
        if let Some(hosts) = children(stats, "hosts").next() {
            line(&mut out, "Hosts", hosts, &["total", "up", "down"])?;
        }
    }
    Ok(())
}

fn write_host(out: &mut impl Write, host: Node<'_, '_>) -> io::Result<()> {
    write!(out, "Host")?;
    let mut addresses = children(host, "address");
    if let Some(address) = addresses.next() {
        write!(out, "  {}", value(address, "addr"))?;
        fields(out, address, &["addrtype", "vendor"])?;
    }
    if let Some(status) = children(host, "status").next() {
        fields(out, status, &["state", "reason", "reason_ttl"])?;
    }
    fields(out, host, &["timedout", "comment"])?;
    writeln!(out)?;
    for address in addresses {
        line(out, "  Address", address, &["addr", "addrtype", "vendor"])?;
    }
    for hostname in children(host, "hostnames").flat_map(|node| children(node, "hostname")) {
        line(out, "  Name", hostname, &["name", "type"])?;
    }
    for ports in children(host, "ports") {
        for extra in children(ports, "extraports") {
            line(out, "  Other ports", extra, &["state", "count"])?;
            for reason in children(extra, "extrareasons") {
                line(
                    out,
                    "    Reason",
                    reason,
                    &["reason", "count", "proto", "ports"],
                )?;
            }
        }
        for port in children(ports, "port") {
            write_port(out, port)?;
        }
    }
    for scope in children(host, "hostscript") {
        scripts(out, scope, "  ", "Host script")?;
    }
    for os_match in children(host, "os").flat_map(|node| children(node, "osmatch")) {
        line(out, "  OS match", os_match, &["name", "accuracy"])?;
        for class in children(os_match, "osclass") {
            line(
                out,
                "    Class",
                class,
                &["vendor", "osfamily", "osgen", "type", "accuracy"],
            )?;
            cpes(out, class, "      ")?;
        }
    }
    for trace in children(host, "trace") {
        line(out, "  Trace", trace, &["proto", "port"])?;
        for hop in children(trace, "hop") {
            line(out, "    Hop", hop, &["ttl", "ipaddr", "host", "rtt"])?;
        }
    }
    Ok(())
}

fn write_port(out: &mut impl Write, port: Node<'_, '_>) -> io::Result<()> {
    write!(
        out,
        "  Port  {}/{}",
        value(port, "portid"),
        value(port, "protocol"),
    )?;
    if let Some(state) = children(port, "state").next() {
        write!(out, "  {}", value(state, "state"))?;
        fields(out, state, &["reason", "reason_ttl", "reason_ip"])?;
    }
    writeln!(out)?;
    if let Some(owner) = children(port, "owner").next() {
        line(out, "    Owner", owner, &["name"])?;
    }
    if let Some(service) = children(port, "service").next() {
        line(
            out,
            "    Service",
            service,
            &[
                "name",
                "product",
                "version",
                "extrainfo",
                "tunnel",
                "proto",
                "rpcnum",
                "lowver",
                "highver",
                "hostname",
                "ostype",
                "devicetype",
                "method",
                "conf",
                "servicefp",
            ],
        )?;
        cpes(out, service, "    ")?;
    }
    scripts(out, port, "    ", "Port script")
}

fn scripts(
    out: &mut impl Write,
    parent: Node<'_, '_>,
    indent: &str,
    scope: &str,
) -> io::Result<()> {
    for script in children(parent, "script") {
        writeln!(out, "{indent}{scope}  {}", value(script, "id"))?;
        for text in script.attribute("output").into_iter().flat_map(str::lines) {
            writeln!(out, "{indent}  {}", display_safe(text))?;
        }
    }
    Ok(())
}

fn cpes(out: &mut impl Write, parent: Node<'_, '_>, indent: &str) -> io::Result<()> {
    for cpe in children(parent, "cpe").filter_map(|node| node.text()) {
        writeln!(out, "{indent}CPE  {}", display_safe(cpe))?;
    }
    Ok(())
}

fn children<'a, 'input: 'a>(
    parent: Node<'a, 'input>,
    tag: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    parent.children().filter(move |node| node.has_tag_name(tag))
}

fn value(node: Node<'_, '_>, key: &str) -> String {
    node.attribute(key).map(display_safe).unwrap_or_default()
}

fn fields(out: &mut impl Write, node: Node<'_, '_>, keys: &[&str]) -> io::Result<()> {
    for &key in keys {
        if let Some(value) = node.attribute(key) {
            write!(out, "  {key}={}", display_safe(value))?;
        }
    }
    Ok(())
}

fn line(out: &mut impl Write, label: &str, node: Node<'_, '_>, keys: &[&str]) -> io::Result<()> {
    write!(out, "{label}")?;
    fields(out, node, keys)?;
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_saved_evidence_and_scopes_without_terminal_controls() {
        let xml = r#"
            <nmaprun version="7.95">
              <prescript><script id="before" output="first&#10;second"/></prescript>
              <host>
                <status state="up"/>
                <address addr="127.0.0.1" addrtype="ipv4"/>
                <address addr="02:00:00:00:00:01" addrtype="mac" vendor="Local"/>
                <hostnames><hostname name="fixture" type="user"/></hostnames>
                <ports>
                  <extraports state="closed" count="5"/>
                  <port portid="111" protocol="udp">
                    <state state="open|filtered" reason="no-response"/>
                    <service name="rpcbind" product="Example RPC" version="3" proto="rpc" rpcnum="100000"/>
                    <script id="port-evidence" output="line A&#10;line B&#x202e;!"/>
                  </port>
                  <port portid="123" protocol="udp"><state state="closed"/></port>
                </ports>
                <hostscript><script id="host-evidence" output="local"/></hostscript>
                <os><osmatch name="Example OS" accuracy="89"/></os>
                <trace proto="tcp" port="80"><hop ttl="1" rtt="0.125" ipaddr="127.0.0.1"/></trace>
              </host>
              <postscript><script id="after" output="last"/></postscript>
            </nmaprun>"#;
        let document = roxmltree::Document::parse(xml).unwrap();
        let mut output = Vec::new();
        write(document.root_element(), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        for evidence in [
            "Pre-scan script  before\n  first\n  second",
            "Host  127.0.0.1  addrtype=ipv4  state=up",
            "Address  addr=02:00:00:00:00:01  addrtype=mac  vendor=Local",
            "Name  name=fixture",
            "Other ports  state=closed  count=5",
            "111/udp  open|filtered  reason=no-response",
            "name=rpcbind  product=Example RPC  version=3  proto=rpc  rpcnum=100000",
            "Port script  port-evidence\n      line A\n      line B!",
            "123/udp  closed",
            "Host script  host-evidence\n    local",
            "OS match  name=Example OS  accuracy=89",
            "Trace  proto=tcp  port=80\n    Hop  ttl=1  ipaddr=127.0.0.1  rtt=0.125",
            "Post-scan script  after\n  last",
        ] {
            assert!(output.contains(evidence), "{evidence}\n{output}");
        }
        assert!(!output.contains('\u{202e}'));
    }
}
