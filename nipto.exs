cat << 'EOF' > nipto.exs
#!/usr/bin/env elixir

# =============================================================
#  NIPTO v2 — Network Inspection & Probing Tool
#  TCP + SSL/TLS Banner, Cert & Security Header Scanner (.exs)
# =============================================================

defmodule Nipto do
  import Bitwise

  @default_timeout 4000
  @default_ports "80,443,8443"
  @top_ports "21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,3306,3389,5432,5900,8080,8443"
  @default_concurrency 150
  @expiry_warn_days 30
  @oid_subject_alt_name {2, 5, 29, 17}

  @security_headers [
    {"strict-transport-security", "HSTS"},
    {"content-security-policy", "CSP"},
    {"x-frame-options", "X-Frame-Options"},
    {"x-content-type-options", "X-Content-Type-Options"}
  ]

  def main(args) do
    :ssl.start()

    {opts, _argv, _invalid} =
      OptionParser.parse(args,
        strict: [
          host: :string,
          ports: :string,
          top_ports: :boolean,
          timeout: :integer,
          concurrency: :integer,
          json: :boolean,
          pretty: :boolean,
          plain: :boolean,
          open_only: :boolean,
          all: :boolean,
          verbose: :boolean,
          out: :string,
          help: :boolean
        ],
        aliases: [
          h: :host,
          p: :ports,
          t: :timeout,
          c: :concurrency,
          j: :json,
          o: :open_only,
          a: :all,
          v: :verbose,
          f: :out
        ]
      )

    cond do
      opts[:help] -> print_help()
      is_nil(opts[:host]) -> print_help()
      true -> run(opts)
    end
  end

  defp print_help do
    IO.puts("""
    NIPTO v2 — TCP + SSL/TLS Banner, Cert & Security Header Scanner

      elixir nipto.exs --host <host | CIDR | list> [--ports 80,443,8443 | 1-1024 | --top-ports]
                       [--timeout 4000] [--concurrency 150] [--open-only | --all]
                       [--verbose] [--json [--pretty] | --plain] [--out <file>]

    Options:
      -h, --host         Target host, comma list, or IPv4 CIDR (e.g. 192.168.1.0/24)
      -p, --ports        Comma list or N-M range  (default: #{@default_ports})
          --top-ports    Scan top 25 most common TCP/web/database ports
      -t, --timeout      Per-port connect/read timeout in ms (default: #{@default_timeout})
      -c, --concurrency  Max parallel connections (default: #{@default_concurrency})
      -o, --open-only    Hide closed/filtered ports (auto-enabled on multi-host/CIDR scans)
      -a, --all          Show closed/filtered ports even on multi-host scans
      -v, --verbose      Include extra details (full SAN list, status line)
      -j, --json         JSON output
          --pretty       Format JSON with indentation (auto-enabled for .json files)
          --plain        Nmap-style plain text report (default)
      -f, --out          Write output to file (auto-selects JSON if ending in .json)
    """)
  end

  defp run(opts) do
    start_ms = System.monotonic_time(:millisecond)
    started_at = NaiveDateTime.utc_now() |> NaiveDateTime.truncate(:second) |> NaiveDateTime.to_string()

    targets = parse_targets(opts[:host])
    timeout = opts[:timeout] || @default_timeout
    concurrency = max(opts[:concurrency] || @default_concurrency, 1)

    port_spec =
      cond do
        opts[:top_ports] == true -> @top_ports
        is_binary(opts[:ports]) -> opts[:ports]
        true -> @default_ports
      end

    ports = parse_ports(port_spec)
    out_file = opts[:out]
    verbose = opts[:verbose] == true
    is_json_file = is_binary(out_file) and String.ends_with?(String.downcase(out_file), ".json")

    if targets == [] or ports == [] do
      IO.puts(:stderr, "[!] No valid targets or ports to scan.")
      System.halt(1)
    end

    show_all = opts[:all] == true

    use_json =
      cond do
        opts[:json] == true -> true
        opts[:plain] == true -> false
        is_json_file -> true
        true -> false
      end

    pretty = opts[:pretty] == true or is_json_file
    jobs = for target <- targets, port <- ports, do: {target, port}

    IO.puts(
      :stderr,
      "[*] NIPTO v2 scanning #{length(targets)} host(s) x #{length(ports)} port(s) " <>
        "(#{length(jobs)} probes, concurrency=#{concurrency})"
    )

    all_results =
      jobs
      |> Task.async_stream(
        fn {host_str, port} ->
          {:ok, host_cl} = to_charlist_safe(host_str)
          scan_port(host_str, host_cl, port, timeout)
        end,
        max_concurrency: concurrency,
        timeout: :infinity,
        ordered: true
      )
      |> Enum.map(fn
        {:ok, res} -> res
        {:exit, reason} -> %{host: "?", port: 0, open: false, reason: inspect(reason), banner: nil, http: nil, tls: nil}
      end)

    elapsed_sec = ((System.monotonic_time(:millisecond) - start_ms) / 1000) |> Float.round(2)

    output =
      if use_json do
        filtered = if show_all, do: all_results, else: Enum.filter(all_results, & &1.open)

        filtered
        |> Enum.map(&format_json_map/1)
        |> encode_json(pretty)
      else
        render_nmap_report(targets, all_results, started_at, elapsed_sec, show_all, verbose)
      end

    if is_binary(out_file) do
      out_file |> Path.dirname() |> File.mkdir_p!()
      File.write!(out_file, output <> "\n")
      IO.puts(:stderr, "[+] Saved report to #{out_file}")
    else
      if not use_json, do: IO.puts(:stderr, "")
      IO.puts(output)
    end
  end

  defp parse_targets(spec) do
    spec
    |> String.split(",", trim: true)
    |> Enum.flat_map(fn item ->
      item = String.trim(item)

      case String.split(item, "/", parts: 2) do
        [ip_str, prefix_str] -> expand_cidr(ip_str, prefix_str)
        [single_host] -> [single_host]
      end
    end)
    |> Enum.uniq()
  end

  defp expand_cidr(ip_str, prefix_str) do
    with {prefix, ""} when prefix in 0..32 <- Integer.parse(prefix_str),
         {:ok, {a, b, c, d}} <- :inet.parse_ipv4_address(String.to_charlist(ip_str)) do
      ip_int = (a <<< 24) ||| (b <<< 16) ||| (c <<< 8) ||| d
      host_bits = 32 - prefix
      mask = if prefix == 0, do: 0, else: (0xFFFFFFFF <<< host_bits) &&& 0xFFFFFFFF
      network = ip_int &&& mask
      broadcast = network ||| (bnot(mask) &&& 0xFFFFFFFF)

      range =
        cond do
          prefix == 32 -> network..network
          prefix >= 31 -> network..broadcast
          true -> (network + 1)..(broadcast - 1)
        end

      Enum.map(range, fn addr ->
        "#{addr >>> 24 &&& 0xFF}.#{addr >>> 16 &&& 0xFF}.#{addr >>> 8 &&& 0xFF}.#{addr &&& 0xFF}"
      end)
    else
      _ ->
        IO.puts(:stderr, "[!] Invalid CIDR specification ignored: #{ip_str}/#{prefix_str}")
        []
    end
  end

  defp parse_ports(spec) do
    spec
    |> String.split(",", trim: true)
    |> Enum.flat_map(fn part ->
      case String.split(String.trim(part), "-", parts: 2) do
        [a, b] ->
          with {start_p, ""} <- Integer.parse(a),
               {end_p, ""} <- Integer.parse(b) do
            Enum.to_list(min(start_p, end_p)..max(start_p, end_p))
          else
            _ ->
              IO.puts(:stderr, "[!] Invalid port range ignored: #{part}")
              []
          end

        [a] ->
          case Integer.parse(a) do
            {p, ""} -> [p]
            _ ->
              IO.puts(:stderr, "[!] Invalid port ignored: #{a}")
              []
          end
      end
    end)
    |> Enum.filter(&(&1 in 1..65_535))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp to_charlist_safe(host) do
    cl = String.to_charlist(host)

    case :inet.parse_address(cl) do
      {:ok, ip} -> {:ok, ip}
      _ -> {:ok, cl}
    end
  end

  defp ssl_base_opts(host_str) do
    base = [
      mode: :binary,
      active: false,
      verify: :verify_none,
      depth: 3,
      log_level: :none
    ]

    case :inet.parse_address(String.to_charlist(host_str)) do
      {:ok, _} -> base
      _ -> Keyword.put(base, :server_name_indication, String.to_charlist(host_str))
    end
  end

  defp scan_port(host_str, host_cl, port, timeout) do
    tcp_opts = [:binary, :inet, active: false, send_timeout: timeout]

    case :gen_tcp.connect(host_cl, port, tcp_opts, timeout) do
      {:ok, socket} ->
        case upgrade_to_tls(socket, host_str, timeout) do
          {:ok, ssl_sock, tls} ->
            {banner, http_info} = grab_https_on_socket(ssl_sock, host_str, timeout)
            :ssl.close(ssl_sock)

            %{
              host: host_str,
              port: port,
              open: true,
              state: "open",
              reason: "syn-ack",
              service: identify_service(port, banner, true),
              banner: banner,
              http: http_info,
              tls: tls
            }

          {:plain, tls_err} ->
            {banner, http_info} = grab_tcp_info(socket, host_str, timeout)
            :gen_tcp.close(socket)

            %{
              host: host_str,
              port: port,
              open: true,
              state: "open",
              reason: "syn-ack",
              service: identify_service(port, banner, false),
              banner: banner,
              http: http_info,
              tls: %{enabled: false, reason: tls_err}
            }
        end

      {:error, :econnrefused} ->
        %{host: host_str, port: port, open: false, state: "closed", reason: "conn-refused", service: guess_service(port), banner: nil, http: nil, tls: nil}

      {:error, :timeout} ->
        %{host: host_str, port: port, open: false, state: "filtered", reason: "no-response", service: guess_service(port), banner: nil, http: nil, tls: nil}

      {:error, reason} ->
        %{host: host_str, port: port, open: false, state: "filtered", reason: to_string(reason), service: guess_service(port), banner: nil, http: nil, tls: nil}
    end
  end

  defp upgrade_to_tls(socket, host_str, timeout) do
    opts = ssl_base_opts(host_str)

    case :ssl.connect(socket, opts, timeout) do
      {:ok, ssl_sock} ->
        {proto_version, proto_str} =
          case :ssl.connection_information(ssl_sock, [:protocol, :selected_cipher_suite]) do
            {:ok, info} ->
              p = Keyword.get(info, :protocol, :unknown)

              s =
                case Keyword.get(info, :selected_cipher_suite) do
                  %{cipher: cipher} when is_atom(cipher) -> to_string(cipher)
                  other -> inspect(other)
                end

              {p, "#{p} / #{s}"}

            _ ->
              {:unknown, "unknown"}
          end

        weak_tls = proto_version in [:tlsv1, :"tlsv1.1", :sslv3]

        cert_info =
          case :ssl.peercert(ssl_sock) do
            {:ok, der_cert} -> extract_cert(der_cert)
            {:error, _} -> empty_cert()
          end

        {:ok, ssl_sock, %{enabled: true, protocol: proto_str, version: proto_version, weak: weak_tls, cert: cert_info}}

      {:error, reason} ->
        {:plain, inspect(reason)}
    end
  end

  defp empty_cert do
    %{cn: nil, sans: [], not_before: nil, not_after: nil, expired: nil, days_remaining: nil}
  end

  defp extract_cert(der_cert) when is_binary(der_cert) do
    {:OTPCertificate, tbs, _sig_alg, _sig} = :public_key.pkix_decode_cert(der_cert, :otp)
    validity = elem(tbs, 5)
    subject = elem(tbs, 6)
    extensions = elem(tbs, 10)

    not_before = format_time(elem(validity, 1))
    not_after = format_time(elem(validity, 2))
    {expired, days_remaining} = cert_expiry_status(not_after)

    %{
      cn: format_rdn(subject),
      sans: extract_sans(extensions),
      not_before: not_before,
      not_after: not_after,
      expired: expired,
      days_remaining: days_remaining
    }
  rescue
    _ -> empty_cert()
  end

  defp extract_cert(_), do: empty_cert()

  defp cert_expiry_status(not_after) when is_binary(not_after) do
    case Date.from_iso8601(not_after) do
      {:ok, exp_date} ->
        diff = Date.diff(exp_date, Date.utc_today())
        {diff < 0, diff}

      _ ->
        {nil, nil}
    end
  end

  defp cert_expiry_status(_), do: {nil, nil}

  defp extract_sans(extensions) when is_list(extensions) do
    extensions
    |> Enum.find_value([], fn
      {:Extension, @oid_subject_alt_name, _critical, san_list} when is_list(san_list) ->
        san_list
        |> Enum.flat_map(fn
          {:dNSName, dns} ->
            [to_string(dns)]

          {:iPAddress, ip} when byte_size(ip) == 4 ->
            <<a, b, c, d>> = ip
            ["#{a}.#{b}.#{c}.#{d}"]

          _ ->
            []
        end)

      _ ->
        nil
    end)
  end

  defp extract_sans(_), do: []

  defp format_rdn({:rdnSequence, seq}) do
    seq
    |> List.flatten()
    |> Enum.map(fn
      {:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, cn}} -> to_string(cn)
      {:AttributeTypeAndValue, {2, 5, 4, 3}, {:printableString, cn}} -> to_string(cn)
      {:AttributeTypeAndValue, {2, 5, 4, 3}, {:teletexString, cn}} -> to_string(cn)
      _ -> nil
    end)
    |> Enum.reject(&is_nil/1)
    |> case do
      [] -> nil
      cns -> Enum.join(cns, ", ")
    end
  end

  defp format_rdn(_), do: nil

  defp format_time({:utcTime, time}) do
    case List.to_string(time) do
      <<yy::binary-size(2), mm::binary-size(2), dd::binary-size(2), _rest::binary>> ->
        year = if String.to_integer(yy) >= 50, do: "19#{yy}", else: "20#{yy}"
        "#{year}-#{mm}-#{dd}"

      raw ->
        raw
    end
  end

  defp format_time({:generalTime, time}) do
    case List.to_string(time) do
      <<yyyy::binary-size(4), mm::binary-size(2), dd::binary-size(2), _rest::binary>> ->
        "#{yyyy}-#{mm}-#{dd}"

      raw ->
        raw
    end
  end

  defp format_time(_), do: nil

  defp grab_tcp_info(socket, host, timeout) do
    case :gen_tcp.recv(socket, 0, min(timeout, 1500)) do
      {:ok, data} ->
        {clean_banner(data), parse_http_headers(data, false)}

      {:error, _} ->
        probe = "HEAD / HTTP/1.1\r\nHost: #{host}\r\nUser-Agent: NIPTO/2.0\r\nConnection: close\r\n\r\n"

        with :ok <- :gen_tcp.send(socket, probe),
             {:ok, data} <- recv_all_tcp(socket, timeout, "") do
          {clean_banner(data), parse_http_headers(data, false)}
        else
          _ -> {nil, nil}
        end
    end
  end

  defp grab_https_on_socket(ssl_sock, host_str, timeout) do
    probe = "HEAD / HTTP/1.1\r\nHost: #{host_str}\r\nUser-Agent: NIPTO/2.0\r\nConnection: close\r\n\r\n"

    with :ok <- :ssl.send(ssl_sock, probe),
         {:ok, data} <- recv_all_ssl(ssl_sock, timeout, "") do
      {clean_banner(data), parse_http_headers(data, true)}
    else
      _ -> {nil, nil}
    end
  end

  defp recv_all_tcp(socket, timeout, acc) do
    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, chunk} when byte_size(acc) < 8192 -> recv_all_tcp(socket, 300, acc <> chunk)
      {:ok, chunk} -> {:ok, acc <> chunk}
      {:error, :closed} when acc != "" -> {:ok, acc}
      {:error, :timeout} when acc != "" -> {:ok, acc}
      err -> err
    end
  end

  defp recv_all_ssl(ssl_sock, timeout, acc) do
    case :ssl.recv(ssl_sock, 0, timeout) do
      {:ok, chunk} when byte_size(acc) < 8192 -> recv_all_ssl(ssl_sock, 300, acc <> chunk)
      {:ok, chunk} -> {:ok, acc <> chunk}
      {:error, :closed} when acc != "" -> {:ok, acc}
      {:error, :timeout} when acc != "" -> {:ok, acc}
      err -> err
    end
  end

  defp parse_http_headers(data, is_tls) do
    if String.valid?(data) and String.starts_with?(data, "HTTP/") do
      lines = String.split(data, ~r/\r?\n/, trim: true)
      status_line = List.first(lines)

      headers =
        lines
        |> Enum.drop(1)
        |> Enum.reduce(%{}, fn line, acc ->
          case String.split(line, ":", parts: 2) do
            [k, v] -> Map.put(acc, String.downcase(String.trim(k)), String.trim(v))
            _ -> acc
          end
        end)

      checks =
        if is_tls do
          @security_headers
        else
          Enum.reject(@security_headers, fn {k, _} -> k == "strict-transport-security" end)
        end

      missing =
        checks
        |> Enum.reject(fn {key, _label} -> Map.has_key?(headers, key) end)
        |> Enum.map(fn {_key, label} -> label end)

      %{
        status: status_line,
        server: Map.get(headers, "server"),
        redirect: Map.get(headers, "location"),
        missing_security_headers: missing
      }
    else
      nil
    end
  end

  defp clean_banner(data) do
    if String.valid?(data) do
      data
      |> String.replace(~r/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/, "")
      |> String.split(~r/\r?\n/, trim: true)
      |> Enum.take(1)
      |> Enum.join(" ")
      |> String.slice(0, 100)
    else
      "<binary: #{byte_size(data)} bytes>"
    end
  end

  defp guess_service(21), do: "ftp"
  defp guess_service(22), do: "ssh"
  defp guess_service(23), do: "telnet"
  defp guess_service(25), do: "smtp"
  defp guess_service(53), do: "domain"
  defp guess_service(80), do: "http"
  defp guess_service(110), do: "pop3"
  defp guess_service(135), do: "msrpc"
  defp guess_service(139), do: "netbios-ssn"
  defp guess_service(143), do: "imap"
  defp guess_service(443), do: "https"
  defp guess_service(445), do: "microsoft-ds"
  defp guess_service(465), do: "smtps"
  defp guess_service(587), do: "submission"
  defp guess_service(993), do: "imaps"
  defp guess_service(995), do: "pop3s"
  defp guess_service(1433), do: "ms-sql-s"
  defp guess_service(3306), do: "mysql"
  defp guess_service(3389), do: "ms-wbt-server"
  defp guess_service(5432), do: "postgresql"
  defp guess_service(5900), do: "vnc"
  defp guess_service(8080), do: "http-proxy"
  defp guess_service(8443), do: "https-alt"
  defp guess_service(_), do: "unknown"

  defp identify_service(port, banner, tls_enabled) do
    b = banner || ""

    cond do
      tls_enabled and String.starts_with?(b, "HTTP/") -> "https"
      tls_enabled -> "ssl/#{guess_service(port)}"
      String.starts_with?(b, "SSH-") -> "ssh"
      String.starts_with?(b, "HTTP/") -> "http"
      String.starts_with?(b, "220") and port == 21 -> "ftp"
      String.starts_with?(b, "220") and port in [25, 587, 465] -> "smtp"
      String.starts_with?(b, "+OK") -> "pop3"
      String.starts_with?(b, "* OK") -> "imap"
      true -> guess_service(port)
    end
  end

  # ---------------- Nmap-style plain text report ----------------

  defp render_nmap_report(targets, results, started_at, elapsed_sec, show_all, verbose) do
    grouped = Enum.group_by(results, & &1.host)
    hosts_up = Enum.count(targets, fn h -> Enum.any?(Map.get(grouped, h, []), & &1.open) end)

    header = "Starting NIPTO v2 scan at #{started_at} UTC"

    sections =
      targets
      |> Enum.flat_map(fn host ->
        host_results = Map.get(grouped, host, [])
        open_ports = Enum.filter(host_results, & &1.open)
        closed_count = length(host_results) - length(open_ports)

        cond do
          open_ports == [] and not show_all and length(targets) > 1 ->
            []

          open_ports == [] and not show_all ->
            [
              """
              Nmap-style scan report for #{host}
              Host appears down or all #{length(host_results)} scanned ports are closed/filtered.
              """
              |> String.trim_trailing()
            ]

          true ->
            shown = if show_all, do: host_results, else: open_ports

            not_shown_line =
              if not show_all and closed_count > 0 do
                "Not shown: #{closed_count} closed/filtered tcp ports\n"
              else
                ""
              end

            col_header =
              String.pad_trailing("PORT", 10) <>
                String.pad_trailing("STATE", 10) <>
                String.pad_trailing("SERVICE", 15) <> "VERSION / DETAILS"

            port_blocks = Enum.map_join(shown, "\n", &format_nmap_port(&1, verbose))

            [
              """
              Nmap-style scan report for #{host}
              Host 
