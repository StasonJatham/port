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

const NAME: &str = "http-title";
pub(super) const FILE_NAME: &str = "http-title.nse";
pub(super) const SOURCE_REVISION: &str = "049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35";
const LEGACY_NAME: &str = "http-title-049fc8a3ff9c.nse";
const SOURCE_HASH: &[u8; 32] = b"\x4f\x4e\x42\x3d\x0d\x26\x5e\x87\x37\x67\xb9\xfe\x70\x64\x6e\x43\x75\xbd\xae\x06\x83\xd2\x25\x6e\x31\xa6\xca\x50\x82\xbd\xc3\xb1";
const MAX_SOURCE: usize = 8 * 1024;
const MAX_BODY: usize = 16 * 1024;
const MAX_HEADER: usize = 8 * 1024;
const MAX_HEAP: usize = 256 * 1024;
const MAX_INSTRUCTIONS: u32 = 50_000;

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

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Script(String);

impl Script {
    #[cfg(test)]
    pub(super) fn fixture(source: &str) -> Self {
        Self(source.into())
    }

    pub(crate) fn load(catalog_directory: Option<&Path>) -> io::Result<Self> {
        let path = if let Some(directory) = catalog_directory {
            match Self::read(&directory.join(FILE_NAME)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => return result,
            }
            directory.with_file_name(LEGACY_NAME)
        } else {
            Self::cache_path()?
        };
        refresh_data(
            &path,
            || Self::read(&path),
            || Self::fetch(&path, SCAN_REFRESH_TIMEOUT),
        )
    }

    pub(crate) fn update() -> io::Result<()> {
        let path = Self::cache_path()?;
        let lock = refresh_lock(&path)?;
        mark_attempt(&lock)?;
        Self::fetch(&path, UPDATE_TIMEOUT).map(|_| ())
    }

    fn cache_path() -> io::Result<PathBuf> {
        Options::service_match_cache()
            .map(|path| path.with_file_name(LEGACY_NAME))
            .ok_or_else(|| io::Error::other("could not find the NSE script cache directory"))
    }

    fn fetch(path: &Path, timeout: Duration) -> io::Result<Self> {
        let script = Self::download(timeout)?;
        persist_rules(path, script.source())?;
        Ok(script)
    }

    pub(super) fn download(timeout: Duration) -> io::Result<Self> {
        let url = format!(
            "https://raw.githubusercontent.com/nmap/nmap/{SOURCE_REVISION}/scripts/{FILE_NAME}"
        );
        Self::verify(download(&url, MAX_SOURCE, timeout)?)
    }

    pub(super) fn source(&self) -> &str {
        &self.0
    }

    fn read(path: &Path) -> io::Result<Self> {
        Self::verify(read_source(path, MAX_SOURCE, "NSE script exceeds 8 KiB")?)
    }

    fn verify(source: String) -> io::Result<Self> {
        if digest(&SHA256, source.as_bytes()).as_ref() != SOURCE_HASH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NSE http-title script does not match the reviewed SHA-256 digest",
            ));
        }
        Ok(Self(source))
    }

    pub(crate) fn run(
        &self,
        body: Option<&[u8]>,
        status: Option<u16>,
        content_type: Option<&[u8]>,
        location: Option<&[u8]>,
    ) -> io::Result<Option<Output>> {
        self.run_lua(body, status, content_type, location)
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn run_lua(
        &self,
        body: Option<&[u8]>,
        status: Option<u16>,
        content_type: Option<&[u8]>,
        location: Option<&[u8]>,
    ) -> mlua::Result<Option<Output>> {
        let lua = Lua::new_with(StdLib::STRING, LuaOptions::default())?;
        lua.set_memory_limit(MAX_HEAP)?;
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(MAX_INSTRUCTIONS),
            |_, _| Err(mlua::Error::runtime("NSE instruction limit exceeded")),
        )?;
        let environment = lua.create_table()?;
        environment.set("SCRIPT_NAME", NAME)?;

        let response = lua.create_table()?;
        response.set("status", status)?;
        if let Some(body) = body {
            response.set(
                "body",
                lua.create_string(&body[..body.len().min(MAX_BODY)])?,
            )?;
        }
        if let Some(value) = content_type {
            let header = lua.create_table()?;
            header.set(
                "content-type",
                lua.create_string(&value[..value.len().min(MAX_HEADER)])?,
            )?;
            response.set("header", header)?;
        }
        if let Some(value) = location {
            let locations = lua.create_table()?;
            locations.set(1, lua.create_string(&value[..value.len().min(MAX_HEADER)])?)?;
            response.set("location", locations)?;
        }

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
        stdnse.set(
            "get_script_args",
            lua.create_function(|_, _: String| Ok(Value::Nil))?,
        )?;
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
        environment.set(
            "require",
            lua.create_function(move |_, name: String| match name.as_str() {
                "http" => Ok(http.clone()),
                "shortport" => Ok(shortport.clone()),
                "stdnse" => Ok(stdnse.clone()),
                "string" => Ok(string.clone()),
                _ => Err(mlua::Error::runtime("NSE module unavailable")),
            })?,
        )?;

        lua.load(&self.0)
            .set_name(NAME)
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
        assert!(Script::verify("return nil".into()).is_err());
        let fixture = Script(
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
            "#
            .into(),
        );
        let result = fixture
            .run(Some(b"fixture"), Some(200), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(result.title.as_deref(), Some("fixture"));
        assert_eq!(result.status, Some(200));
        assert_eq!(result.text, "fi");
        assert!(
            Script("require 'io'".into())
                .run(None, None, None, None)
                .is_err()
        );
    }
}
