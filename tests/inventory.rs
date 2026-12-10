use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Server {
    fn start(command: &mut Command) -> (Self, String) {
        let mut server = Self(command.stderr(Stdio::piped()).spawn().unwrap());
        let mut line = String::new();
        BufReader::new(server.0.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line.trim().strip_prefix("port API listening on ").unwrap();
        (server, format!("{address}/v1/scans"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn request(agent: &ureq::Agent, method: &str, url: &str, body: Value) -> (u16, Value) {
    let mut response = match method {
        "POST" => agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(body.to_string()),
        "GET" => agent.get(url).call(),
        "DELETE" => agent.delete(url).call(),
        _ => unreachable!(),
    }
    .unwrap();
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().unwrap();
    let payload = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body).unwrap()
    };
    (status, payload)
}

fn finished(agent: &ureq::Agent, url: &str) -> Value {
    finished_snapshot(agent, url)["report"].take()
}

fn finished_snapshot(agent: &ureq::Agent, url: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (status, snapshot) = request(agent, "GET", url, Value::Null);
        assert_eq!(status, 200);
        if snapshot["report"]["status"] != "running" {
            return snapshot;
        }
        assert!(Instant::now() < deadline, "{snapshot}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn ipv4_ranges_work_through_the_cli_and_api() {
    let binary = env!("CARGO_BIN_EXE_port");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let port_flag = port.to_string();
    let flags = ["--open", "-p", port_flag.as_str()];
    let target = "127.0.0.1-14";
    let addresses: Vec<_> = (1..=14).map(|octet| format!("127.0.0.{octet}")).collect();
    let output = Command::new(binary)
        .args(["--json", target])
        .args(flags)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cli["coverage"]["completed"], addresses.len());
    assert_eq!(cli["addresses"], json!(addresses));
    assert_eq!(cli["findings"][0]["port"], port);
    assert_eq!(cli["findings"][0]["address"], "127.0.0.1");

    let mut server = Command::new(binary);
    server.args(["serve", "--bind", "127.0.0.1:0"]);
    for address in &addresses {
        server.args(["--allow", address]);
    }
    let (_server, scans) = Server::start(&mut server);
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .new_agent();
    let denied = json!({"target": "127.0.0.1-15", "flags": flags});
    assert_eq!(request(&agent, "POST", &scans, denied).0, 403);
    let scan = json!({"target": target, "flags": flags});
    let (status, accepted) = request(&agent, "POST", &scans, scan);
    assert_eq!(status, 202);
    let id = accepted["id"].as_str().unwrap();
    let report = finished(&agent, &format!("{scans}/{id}"));
    assert_eq!(report["status"], "completed");
    for key in ["target", "addresses", "coverage", "findings"] {
        assert_eq!(report[key], cli[key], "{key}");
    }
}

#[test]
fn local_api_accepts_a_target_without_a_startup_allowlist() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_server, scans) = Server::start(Command::new(env!("CARGO_BIN_EXE_port")).args([
        "serve",
        "--bind",
        "127.0.0.1:0",
    ]));
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .new_agent();
    let scan = json!({"target":"127.0.0.1","flags":["--open","-p",port.to_string()]});
    let cross_origin = agent
        .post(&scans)
        .header("Origin", "https://example.invalid")
        .header("Content-Type", "application/json")
        .send(scan.to_string())
        .unwrap();
    assert_eq!(cross_origin.status().as_u16(), 403);
    assert_eq!(
        request(&agent, "POST", &scans, json!({"target":"0.0.0.0"})).0,
        400
    );
    let (status, accepted) = request(&agent, "POST", &scans, scan.clone());
    assert_eq!(status, 202);
    let id = accepted["id"].as_str().unwrap();
    let report = finished(&agent, &format!("{scans}/{id}"));
    assert_eq!(report["status"], "completed");
    assert_eq!(report["findings"][0]["port"], port);
    assert_eq!(report["findings"][0]["state"], "open");
    let (status, cached) = request(&agent, "POST", &scans, scan.clone());
    assert_eq!(status, 200);
    assert_eq!(cached["id"], id);
    let mut refresh = scan;
    refresh["ignore_cache"] = json!(true);
    let (status, fresh) = request(&agent, "POST", &scans, refresh);
    assert_eq!(status, 202);
    assert_ne!(fresh["id"], id);
}

#[test]
fn local_api_runs_distinct_jobs_and_cancels_only_the_requested_job() {
    let first_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (_server, scans) = Server::start(Command::new(env!("CARGO_BIN_EXE_port")).args([
        "serve",
        "--bind",
        "127.0.0.1:0",
    ]));
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .new_agent();
    let silent_scan = |socket: &UdpSocket| {
        let port = socket.local_addr().unwrap().port().to_string();
        json!({"target":"127.0.0.1","flags":["-sU","-p",port,"--udp-timeout","30s"]})
    };
    let first_scan = silent_scan(&first_socket);
    let (status, first) = request(&agent, "POST", &scans, first_scan.clone());
    assert_eq!(status, 202);
    let (status, second) = request(&agent, "POST", &scans, silent_scan(&second_socket));
    assert_eq!(status, 202);
    assert_ne!(first["id"], second["id"]);
    let first_job = format!("{scans}/{}", first["id"].as_str().unwrap());
    let second_job = format!("{scans}/{}", second["id"].as_str().unwrap());

    let deadline = Instant::now() + Duration::from_secs(3);
    for job in [&first_job, &second_job] {
        loop {
            let (status, snapshot) = request(&agent, "GET", job, Value::Null);
            assert_eq!(status, 200);
            assert_eq!(snapshot["report"]["status"], "running");
            if snapshot["report"]["coverage"]["attempted"] == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "{snapshot}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let mut duplicate_scan = first_scan.clone();
    duplicate_scan["ignore_cache"] = json!(true);
    let (status, duplicate) = request(&agent, "POST", &scans, duplicate_scan);
    assert_eq!(status, 200);
    assert_eq!(duplicate["id"], first["id"]);
    let port = listener.local_addr().unwrap().port();
    let tcp_scan = json!({"target":"127.0.0.1","flags":["-p",port.to_string()]});
    assert_eq!(request(&agent, "POST", &scans, tcp_scan.clone()).0, 409);

    assert_eq!(request(&agent, "DELETE", &first_job, Value::Null).0, 202);
    assert_eq!(finished(&agent, &first_job)["status"], "cancelled");
    let (status, cached) = request(&agent, "POST", &scans, first_scan);
    assert_eq!(status, 200);
    assert_eq!(cached["id"], first["id"]);
    assert_eq!(cached["report"]["status"], "cancelled");
    let (_, remaining) = request(&agent, "GET", &second_job, Value::Null);
    assert_eq!(remaining["report"]["status"], "running");

    let (status, third) = request(&agent, "POST", &scans, tcp_scan);
    assert_eq!(status, 202);
    let third_job = format!("{scans}/{}", third["id"].as_str().unwrap());
    let report = finished(&agent, &third_job);
    assert_eq!(report["status"], "completed");
    assert_eq!(report["coverage"]["completed"], 1);
    assert_eq!(report["findings"][0]["port"], port);
    assert_eq!(report["findings"][0]["state"], "open");
    assert_eq!(request(&agent, "DELETE", &second_job, Value::Null).0, 202);
    assert_eq!(finished(&agent, &second_job)["status"], "cancelled");
}

#[test]
fn cli_text_displays_confirmed_states_and_can_show_uncertain_results() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let transient = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port();
    let closed = transient.local_addr().unwrap().port();
    let udp = silent.local_addr().unwrap().port();
    drop(transient);
    let selection = format!("T:{open},{closed},U:{udp}");
    let scan = |flags: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_port"))
            .args([
                "--plain",
                "-sT",
                "-sU",
                "-p",
                &selection,
                "--udp-timeout",
                "50ms",
            ])
            .args(flags)
            .arg("127.0.0.1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("scan.txt");
    let text = scan(&["-oN", file.to_str().unwrap()]);
    assert_eq!(text, std::fs::read_to_string(file).unwrap());
    assert!(text.contains(&format!("{open}/tcp")));
    assert!(text.contains(&format!("{closed}/tcp")) && text.contains("closed"));
    assert!(!text.contains(&format!("{udp}/udp")));
    assert!(text.contains("3/3 ports checked · 1 open · 1 closed · 1 uncertain"));
    assert!(text.contains("Performance ·") && text.contains("ports/s discovery"));

    let compact = scan(&["--traceroute"]);
    assert!(compact.lines().last().unwrap().starts_with("Performance ·"));
    let verbose_file = directory.path().join("verbose.txt");
    let verbose = scan(&[
        "--traceroute",
        "--verbose",
        "-oN",
        verbose_file.to_str().unwrap(),
    ]);
    assert!(verbose.contains("\nHost 127.0.0.1\n  Route\n"));
    assert_eq!(verbose, std::fs::read_to_string(verbose_file).unwrap());

    let reasons = scan(&["--reason"]);
    assert!(reasons.contains("open|filtered") && reasons.contains("no matching reply"));
    let open_only = scan(&["--open", "--reason"]);
    assert!(!open_only.contains(&format!("{closed}/tcp")));
    assert!(!open_only.contains(&format!("{udp}/udp")));
    assert!(open_only.contains("1 open · 1 closed · 1 uncertain"));
    let json: Value = serde_json::from_str(&scan(&["--json"])).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 3);
    assert_eq!(json["findings"][2]["state"], "open|filtered");
    assert_eq!(
        json["stats"]["outcomes"],
        json!({"open": 1, "closed": 1, "uncertain": 1})
    );
    assert!(
        json["stats"]["discovery_ports_per_second"]
            .as_f64()
            .unwrap()
            > 0.0
    );
    let json_file = directory.path().join("scan.json");
    scan(&["--open", "-oJ", json_file.to_str().unwrap()]);
    let json: Value = serde_json::from_slice(&std::fs::read(json_file).unwrap()).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json["stats"]["outcomes"]["closed"], 1);
}

#[test]
fn cli_and_api_inventory_use_the_same_results_and_support_cancellation() {
    let binary = env!("CARGO_BIN_EXE_port");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = listener.local_addr().unwrap().port();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = silent.local_addr().unwrap().port();
    let cache = tempfile::tempdir().unwrap();
    std::fs::write(
        cache.path().join("nmap-services"),
        format!(
            "fixture-web {tcp}/tcp 0.9\nfixture-other 1/tcp 0.8\nfixture-silent {udp}/udp 0.4\n"
        ),
    )
    .unwrap();
    std::fs::write(
        cache.path().join("service-matches"),
        "match fixture m|^Fixture|\n",
    )
    .unwrap();
    let cli = Command::new(binary)
        .args([
            "--json",
            "--open",
            "-sT",
            "-p",
            &tcp.to_string(),
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(cli["status"], "completed");
    assert_eq!(cli["coverage"]["completed"], 1);
    assert_eq!(cli["findings"][0]["port"], tcp);
    assert_eq!(cli["findings"][0]["state"], "open");
    let text = Command::new(binary)
        .args([
            "--plain",
            "--reason",
            "--version-intensity",
            "2",
            "-p",
            &tcp.to_string(),
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("REASON") && text.contains("connected"));

    let (_server, scans) = Server::start(
        Command::new(binary)
            .args(["serve", "--bind", "127.0.0.1:0", "--allow", "127.0.0.1"])
            .env("PORT_CACHE_DIR", cache.path()),
    );
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .new_agent();

    let tcp_scan = json!({"target":"127.0.0.1","flags":["--open","-p",tcp.to_string()]});
    let udp_scan =
        json!({"target":"127.0.0.1","flags":["-sU","-p",udp.to_string(),"--udp-timeout","5s"]});
    assert_eq!(
        request(&agent, "POST", &scans, json!({"target":"127.0.0.2"})).0,
        403
    );
    let (status, active) = request(&agent, "POST", &scans, udp_scan.clone());
    assert_eq!(status, 202);
    let (status, duplicate) = request(&agent, "POST", &scans, udp_scan);
    assert_eq!(status, 200);
    assert_eq!(duplicate["id"], active["id"]);
    let job = format!("{scans}/{}", active["id"].as_str().unwrap());
    assert_eq!(request(&agent, "DELETE", &job, Value::Null).0, 202);
    assert_eq!(finished(&agent, &job)["status"], "cancelled");
    assert_eq!(request(&agent, "DELETE", &job, Value::Null).0, 204);

    let (status, completed) = request(&agent, "POST", &scans, tcp_scan);
    assert_eq!(status, 202);
    let job = format!("{scans}/{}", completed["id"].as_str().unwrap());
    let api = finished(&agent, &job);
    assert_eq!(api["status"], "completed");
    assert_eq!(api["coverage"], cli["coverage"]);
    assert_eq!(api["findings"], cli["findings"]);

    let named = [
        "--open",
        "--top-ports",
        "1",
        "-p",
        "fixture-*",
        "--exclude-ports",
        "fixture-other",
    ];
    let output = Command::new(binary)
        .args(["--json", "127.0.0.1"])
        .args(named)
        .env("PORT_CACHE_DIR", cache.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["findings"], cli["findings"]);
    let (status, named) = request(
        &agent,
        "POST",
        &scans,
        json!({"target":"127.0.0.1","flags":named}),
    );
    assert_eq!(status, 200);
    assert_eq!(named["id"], completed["id"]);

    std::fs::write(
        cache.path().join("service-matches"),
        concat!(
            "match fixture m|^Fixture|\n",
            "Probe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\nports 80\n",
            "match http m|^HTTP/1\\.0 200 OK\\r\\nServer: Fixture| p/Fixture/ o/FixtureOS/\n",
        ),
    )
    .unwrap();
    let runtime_os = std::env::consts::OS;
    std::fs::write(
        cache.path().join("nmap-os-db"),
        format!("MatchPoints\nFingerprint Fixture\nClass Vendor | {runtime_os} | 1 | server\n"),
    )
    .unwrap();
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let web_port = web.local_addr().unwrap().port().to_string();
    let response = b"HTTP/1.0 200 OK\r\nServer: Fixture\r\nContent-Type: text/html\r\n\r\n<title>Test inventory</title>";
    let responder = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = web.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut probe = [0; 18];
            if stream.read_exact(&mut probe).is_ok() {
                assert_eq!(&probe, b"GET / HTTP/1.0\r\n\r\n");
                stream.write_all(response).unwrap();
            }
        }
    });
    let flags = ["--open", "-O", "-p", &web_port, "--http-ports", &web_port];
    let output = Command::new(binary)
        .args(["--json", "127.0.0.1"])
        .args(flags)
        .env("PORT_CACHE_DIR", cache.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let service = &report["findings"][0]["service"];
    assert_eq!(service["name"], "http");
    assert_eq!(service["fingerprint"]["http_title"], "Test inventory");
    assert_eq!(service["fingerprint"]["os"], "FixtureOS");
    let diagnostic = &report["host_diagnostics"][0];
    assert!(
        diagnostic["os"]["family"]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case(runtime_os)
    );
    let reference = &diagnostic["nmap_os_reference"];
    assert_eq!(reference["family"], runtime_os);
    assert_eq!(reference["vendors"], json!(["Vendor"]));
    let (status, web) = request(
        &agent,
        "POST",
        &scans,
        json!({"target":"127.0.0.1","flags":flags}),
    );
    assert_eq!(status, 202);
    let job = format!("{scans}/{}", web["id"].as_str().unwrap());
    let snapshot = finished_snapshot(&agent, &job);
    let api = &snapshot["report"];
    assert_eq!(api["findings"][0]["service"], *service);
    assert_eq!(api["host_diagnostics"][0]["os"], diagnostic["os"]);
    assert_eq!(api["host_diagnostics"][0]["nmap_os_reference"], *reference);
    let stats = &snapshot["stats"];
    assert_eq!(
        stats["outcomes"],
        json!({"open":1,"closed":0,"uncertain":0})
    );
    assert!(stats["elapsed_us"].as_u64().unwrap() >= stats["discovery_us"].as_u64().unwrap());
    assert!(stats["process_cpu_us"].is_u64());
    assert!(stats["process_peak_rss_bytes"].as_u64().unwrap() > 0);
    assert_eq!(stats["probe_bytes_sent"], b"GET / HTTP/1.0\r\n\r\n".len());
    assert_eq!(stats["probe_bytes_received"], response.len());
    let port_timing = &snapshot["port_timings"][0];
    assert_eq!(port_timing["endpoint"], format!("127.0.0.1:{web_port}"));
    assert_eq!(port_timing["protocol"], "tcp");
    assert_eq!(port_timing["attempts"], 1);
    assert!(port_timing["discovery_us"].is_u64());
    assert!(port_timing["service_us"].is_u64());
    assert_eq!(request(&agent, "GET", &job, Value::Null).1, snapshot);
    responder.join().unwrap();

    let timeout_flags = |duration| {
        json!({"target":"127.0.0.1","flags":[
            "-sU", "-p", udp.to_string(), "--udp-timeout", "2s", "--host-timeout", duration
        ]})
    };
    let (status, limited) = request(&agent, "POST", &scans, timeout_flags("100ms"));
    assert_eq!(status, 202);
    let job = format!("{scans}/{}", limited["id"].as_str().unwrap());
    let report = finished(&agent, &job);
    assert_eq!(report["status"], "failed");
    assert_eq!(report["coverage"]["completed"], 0);
    let (status, duplicate) = request(&agent, "POST", &scans, timeout_flags("0.1"));
    assert_eq!(status, 200);
    assert_eq!(duplicate["id"], limited["id"]);

    #[cfg(unix)]
    {
        let mut server = _server;
        assert_eq!(
            unsafe { libc::kill(server.0.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = server.0.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
