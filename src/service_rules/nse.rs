use super::{
    SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, import::download, mark_attempt, persist_rules,
    read_source, refresh_data, refresh_lock,
};
use crate::options::Options;
use mlua::{
    Function, HookTriggers, Lua, LuaOptions, LuaString, StdLib, Table, Value, chunk::ChunkMode,
};
use ring::digest::{SHA256, digest};
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) const SOURCE_REVISION: &str = "049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35";
const MAX_SOURCE: usize = 8 * 1024;
const MAX_BODY: usize = 16 * 1024;
const MAX_HEADER: usize = 8 * 1024;
const MAX_HEAP: usize = 256 * 1024;
const MAX_INSTRUCTIONS: u32 = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Title,
    Headers,
}

impl Kind {
    pub(crate) const ALL: [Self; 2] = [Self::Title, Self::Headers];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Title => "http-title",
            Self::Headers => "http-headers",
        }
    }

    pub(super) fn file_name(self) -> &'static str {
        match self {
            Self::Title => "http-title.nse",
            Self::Headers => "http-headers.nse",
        }
    }

    fn legacy_name(self) -> String {
        format!("{}-{}.nse", self.name(), &SOURCE_REVISION[..12])
    }

    fn sha256(self) -> &'static [u8; 32] {
        match self {
            Self::Title => b"\x4f\x4e\x42\x3d\x0d\x26\x5e\x87\x37\x67\xb9\xfe\x70\x64\x6e\x43\x75\xbd\xae\x06\x83\xd2\x25\x6e\x31\xa6\xca\x50\x82\xbd\xc3\xb1",
            Self::Headers => b"\x24\x40\xfb\x16\x2f\xce\xc9\xda\xe7\x45\x2d\xf7\x5e\xa5\xea\x69\x8e\xfb\x28\x8a\x5b\xe9\xe9\x7f\x23\x05\xba\x23\x86\x2e\x7b\x9f",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Output {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct Response<'a> {
    pub status: Option<u16>,
    pub body: Option<&'a [u8]>,
    pub content_type: Option<&'a [u8]>,
    pub location: Option<&'a [u8]>,
    pub head: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Script {
    kind: Kind,
    source: String,
}

impl Script {
    #[cfg(test)]
    pub(super) fn fixture(kind: Kind, source: &str) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }

    pub(crate) fn load(kind: Kind, catalog_directory: Option<&Path>) -> io::Result<Self> {
        let path = if let Some(directory) = catalog_directory {
            match Self::read(kind, &directory.join(kind.file_name())) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => return result,
            }
            directory.with_file_name(kind.legacy_name())
        } else {
            Self::cache_path(kind)?
        };
        refresh_data(
            &path,
            || Self::read(kind, &path),
            || Self::fetch(kind, &path, SCAN_REFRESH_TIMEOUT),
        )
    }

    pub(crate) fn update() -> io::Result<()> {
        for kind in Kind::ALL {
            let path = Self::cache_path(kind)?;
            let lock = refresh_lock(&path)?;
            mark_attempt(&lock)?;
            Self::fetch(kind, &path, UPDATE_TIMEOUT)?;
        }
        Ok(())
    }

    fn cache_path(kind: Kind) -> io::Result<PathBuf> {
        Options::service_match_cache()
            .map(|path| path.with_file_name(kind.legacy_name()))
            .ok_or_else(|| io::Error::other("could not find the NSE script cache directory"))
    }

    fn fetch(kind: Kind, path: &Path, timeout: Duration) -> io::Result<Self> {
        let script = Self::download(kind, timeout)?;
        persist_rules(path, script.source())?;
        Ok(script)
    }

    pub(super) fn download(kind: Kind, timeout: Duration) -> io::Result<Self> {
        let url = format!(
            "https://raw.githubusercontent.com/nmap/nmap/{SOURCE_REVISION}/scripts/{}",
            kind.file_name()
        );
        Self::verify(kind, download(&url, MAX_SOURCE, timeout)?)
    }

    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    pub(super) fn source(&self) -> &str {
        &self.source
    }

    fn read(kind: Kind, path: &Path) -> io::Result<Self> {
        Self::verify(
            kind,
            read_source(path, MAX_SOURCE, "NSE script exceeds 8 KiB")?,
        )
    }

    fn verify(kind: Kind, source: String) -> io::Result<Self> {
        if digest(&SHA256, source.as_bytes()).as_ref() != kind.sha256() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "NSE {} script does not match the reviewed SHA-256 digest",
                    kind.name()
                ),
            ));
        }
        Ok(Self { kind, source })
    }

    pub(crate) fn run(&self, response: &Response<'_>) -> io::Result<Option<Output>> {
        self.run_lua(response)
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn run_lua(&self, captured: &Response<'_>) -> mlua::Result<Option<Output>> {
        let library = match self.kind {
            Kind::Title => StdLib::STRING,
            Kind::Headers => StdLib::TABLE,
        };
        let lua = Lua::new_with(library, LuaOptions::default())?;
        lua.set_memory_limit(MAX_HEAP)?;
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(MAX_INSTRUCTIONS),
            |_, _| Err(mlua::Error::runtime("NSE instruction limit exceeded")),
        )?;
        let environment = lua.create_table()?;
        environment.set("SCRIPT_NAME", self.kind.name())?;

        let response = lua.create_table()?;
        response.set("status", captured.status)?;
        match self.kind {
            Kind::Title => {
                if let Some(body) = captured.body {
                    response.set(
                        "body",
                        lua.create_string(&body[..body.len().min(MAX_BODY)])?,
                    )?;
                }
                if let Some(value) = captured.content_type {
                    let header = lua.create_table()?;
                    header.set(
                        "content-type",
                        lua.create_string(&value[..value.len().min(MAX_HEADER)])?,
                    )?;
                    response.set("header", header)?;
                }
                if let Some(value) = captured.location {
                    let locations = lua.create_table()?;
                    locations.set(1, lua.create_string(&value[..value.len().min(MAX_HEADER)])?)?;
                    response.set("location", locations)?;
                }
            }
            Kind::Headers => {
                let raw_header = lua.create_table()?;
                let lines = captured.head[..captured.head.len().min(MAX_HEADER)]
                    .split(|&byte| byte == b'\n')
                    .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
                    .skip_while(|line| line.is_empty())
                    .skip(1)
                    .take_while(|line| !line.is_empty());
                for (offset, line) in lines.enumerate() {
                    raw_header.raw_set(offset + 1, lua.create_string(line)?)?;
                }
                response.set("rawheader", raw_header)?;
            }
        }

        let modules = lua.create_table()?;
        let http = lua.create_table()?;
        let mut read = false;
        http.set(
            "get",
            lua.create_function_mut(move |_, (_, _, path): (Value, Value, String)| {
                if read || path != "/" {
                    return Err(mlua::Error::runtime(
                        "NSE requires the captured root response",
                    ));
                }
                read = true;
                Ok(response.clone())
            })?,
        )?;
        let shortport = lua.create_table()?;
        shortport.set(
            "http",
            lua.create_function(|_, _: (Value, Value)| Ok(true))?,
        )?;
        let stdnse = lua.create_table()?;
        let kind = self.kind;
        stdnse.set(
            "get_script_args",
            lua.create_function(move |_, name: String| {
                Ok((kind == Kind::Headers && name == "http-headers.useget").then_some(true))
            })?,
        )?;
        match self.kind {
            Kind::Title => {
                stdnse.set(
                    "output_table",
                    lua.create_function(|lua, (): ()| lua.create_table())?,
                )?;
                let string: Table = lua.globals().get("string")?;
                let methods = ["match", "gsub", "sub", "format"].map(|name| {
                    string
                        .get::<Function>(name)
                        .map(|function| (name, function))
                });
                string.clear()?;
                for method in methods {
                    let (name, function) = method?;
                    string.set(name, function)?;
                }
                modules.set("string", string)?;
            }
            Kind::Headers => {
                stdnse.set("debug1", lua.create_function(|_, _: Value| Ok(()))?)?;
                stdnse.set(
                    "format_output",
                    lua.create_function(|_, (success, data): (bool, Value)| {
                        match (success, data) {
                            (true, Value::Table(lines)) => Ok(lines
                                .sequence_values::<LuaString>()
                                .map(|line| line.map(|line| line.to_string_lossy()))
                                .collect::<mlua::Result<Vec<_>>>()?
                                .join("\n")),
                            (false, Value::String(error)) => {
                                Err(mlua::Error::runtime(error.to_string_lossy()))
                            }
                            _ => Err(mlua::Error::runtime("invalid NSE header output")),
                        }
                    })?,
                )?;
                let table: Table = lua.globals().get("table")?;
                let allowed = lua.create_table()?;
                allowed.set("insert", table.get::<Function>("insert")?)?;
                modules.set("table", allowed)?;
            }
        }
        modules.set("http", http)?;
        modules.set("shortport", shortport)?;
        modules.set("stdnse", stdnse)?;
        environment.set(
            "require",
            lua.create_function(move |_, name: String| {
                modules
                    .get::<Option<Table>>(name)?
                    .ok_or_else(|| mlua::Error::runtime("NSE module unavailable"))
            })?,
        )?;

        lua.load(&self.source)
            .set_name(self.kind.name())
            .set_environment(environment.clone())
            .set_mode(ChunkMode::Text)
            .exec()?;
        if !environment
            .get::<Function>("portrule")?
            .call::<bool>((Value::Nil, Value::Nil))?
        {
            return Ok(None);
        }
        let action: Function = environment.get("action")?;
        if self.kind == Kind::Headers {
            return Ok(action
                .call::<Option<LuaString>>((Value::Nil, Value::Nil))?
                .map(|text| Output {
                    status: captured.status,
                    text: text.to_string_lossy(),
                    ..Default::default()
                }));
        }
        let (table, text): (Option<Table>, Option<LuaString>) =
            action.call((Value::Nil, Value::Nil))?;
        let Some(table) = table else { return Ok(None) };
        let title: Option<LuaString> = table.get("title")?;
        let redirect_url: Option<LuaString> = table.get("redirect_url")?;
        Ok(Some(Output {
            title: title.map(|value| value.to_string_lossy()),
            status: table.get("status")?,
            redirect_url: redirect_url.map(|value| value.to_string_lossy()),
            text: text
                .map(|value| value.to_string_lossy())
                .unwrap_or_default(),
            error: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_source_and_exposes_only_the_captured_response() {
        for kind in Kind::ALL {
            assert!(Script::verify(kind, "return nil".into()).is_err());
            assert!(
                Script::fixture(kind, "require 'io'")
                    .run(&Response::default())
                    .is_err()
            );
        }
        let fixture = Script::fixture(
            Kind::Title,
            r#"
                local http = require "http"
                local string = require "string"
                portrule = require "shortport".http
                action = function()
                    if io or os or package or debug or load or ("").dump then
                        return {title = "unexpected capability"}, ""
                    end
                    local response = http.get(nil, nil, "/")
                    return {title = response.body, status = response.status}, string.sub(response.body, 1, 2)
                end
            "#,
        );
        let result = fixture
            .run(&Response {
                body: Some(b"fixture"),
                status: Some(200),
                ..Default::default()
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.title.as_deref(), Some("fixture"));
        assert_eq!(result.status, Some(200));
        assert_eq!(result.text, "fi");
    }

    #[test]
    fn headers_use_the_captured_root_get_with_ordered_raw_headers() {
        let fixture = Script::fixture(
            Kind::Headers,
            r#"
                local http = require "http"
                local stdnse = require "stdnse"
                local table = require "table"
                portrule = require "shortport".http
                action = function()
                    if not stdnse.get_script_args(SCRIPT_NAME .. ".useget") or http.can_use_head then
                        error("expected GET")
                    end
                    local response = http.get(nil, nil, "/")
                    if response.body then error("unexpected body") end
                    table.insert(response.rawheader, "(Request type: GET)")
                    return stdnse.format_output(true, response.rawheader)
                end
            "#,
        );
        let response = Response {
            status: Some(301),
            body: Some(b"not available to the header script"),
            head: b"HTTP/1.1 301 Moved\r\nX-Header:  one\r\nX-Header: two\r\n\r\nignored",
            ..Default::default()
        };
        let result = fixture.run(&response).unwrap().unwrap();
        assert_eq!(result.status, Some(301));
        assert_eq!(
            result.text,
            "X-Header:  one\nX-Header: two\n(Request type: GET)"
        );
    }
}
