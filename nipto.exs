#!/usr/bin/env elixir

# =============================================================
#  NIPTO v2.1 — Network Inspection & Probing Tool
#  TCP + SSL/TLS Banner, Cert & Security Header Scanner (.exs)
#
#  Usage:
#    elixir nipto.exs --host example.com --ports 80,443,8443 -v
#    elixir nipto.exs --host 192.168.1.0/24 --ports 22,80,443 -c 100 --out scan.json
#    elixir nipto.exs --host router.local --ports 443,8443 --json --pretty
# =============================================================

defmodule Nipto do
  import Bitwise

  @default_timeout 4000
  @default_ports "80,443,8443"
  @default_concurrency 150
  @expiry_warn_days 30
  @max_hosts 65_536          # FIX: hard cap on CIDR expansion
  @max_recv_bytes 8192       # FIX: byte cap for banner accumulation
  @max_recv_chunks 64        # FIX: chunk cap so a trickling server can't loop forever
  @oid_subject_alt_name {2, 5, 29, 17}

  @security_headers [
    {"strict-transport-security", "HSTS"},
    {"content-security-policy", "CSP"},
    {"x-frame-options", "X-Frame-Options"},
    {"x-content-type-options", "X-Content-Type-Options"}
  ]

  def main(args) do
    # FIX: :ssl.start() is deprecated; ensure the app + deps are started
    {:ok, _} = Application.ensure_all_started(:ssl)

    {opts, _argv, _invalid} =
      OptionParser.parse(args,
        strict: [
          host: :string,
          ports: :string,
          timeout: :integer,
          concurrency: :integer,
          json: :boolean,
          pretty: :boolean,
          table: :boolean,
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
    NIPTO v2.1 — TCP + SSL/TLS Banner, Cert & Security Header Scanner

      elixir nipto.exs --host <host | CIDR | list> [--ports 80,443,8443 | 1-1024]
                       [--timeout 4000] [--concurrency 150] [--open-only | --all]
                       [--verbose] [--json [--pretty] | --table] [--out <file>]

    Options:
      -h, --host         Target host, comma list, or IPv4 CIDR (e.g. 192.168.1.0/24)
      -p, --ports        Comma list or N-M range  (default: #{@default_ports})
      -t, --timeout      Per-port connect/read timeout in ms (default: #{@default_timeout})
      -c, --concurrency  Max parallel connections (default: #{@default_concurrency})
      -o, --open-only    Hide closed/filtered ports (auto-enabled on multi-host/CIDR scans)
      -a, --all          Show closed/filtered ports even on CIDR scans
      -v, --verbose      Show missing HTTP security headers & extra details in table view
      -j, --json         JSON output
          --pretty       Format JSON with indentation (auto-enabled for .json files)
          --table        Table output (default; ignored if --out ends in .json)
      -f, --out          Write output to file (auto-selects JSON if ending in .json)

      Max hosts per CIDR: #{@max_hosts}
    """)
  end

  defp run(opts) do
    targets = parse_targets(opts[:host])
    timeout = opts[:timeout] || @default_timeout
    concurrency = max(opts[:concurrency] || @default_concurrency, 1)
    ports = parse_ports(opts[:ports] || @default_ports)
    out_file = opts[:out]
    verbose = opts[:verbose] || false
    is_json_file = is_binary(out_file) and String.ends_with?(String.downcase(out_file), ".json")

    if targets == [] or ports == [] do
      IO.puts(:stderr, "[!] No valid targets or ports to scan.")
      System.halt(1)
    end

    open_only =
      cond do
        opts[:all] -> false
        opts[:open_only] -> true
        length(targets) > 1 -> true
        true -> false
      end

    # FIX: warn instead of silently overriding an explicit --table
    use_json =
      cond do
        opts[:json] -> true
        opts[:table] -> false
        is_json_file -> true
        true -> false
      end

    if opts[:table] and use_json do
      IO.puts(:stderr, "[!] --table ignored: output file is .json (use a different extension or --out without .json)")
    end

    pretty = opts[:pretty] || is_json_file
    jobs = for target <- targets, port <- ports, do: {target, port}

    IO.puts(
      :stderr,
      "[*] NIPTO v2.1 scanning #{length(targets)} host(s) x #{length(ports)} port(s) " <>
        "(#{length(jobs)} probes, concurrency=#{concurrency})"
    )

    results =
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
        {:exit, reason} -> %{host: "?", port: 0, open: false, error: inspect(reason), banner: nil, http: nil, tls: nil}
      end)
      |> then(fn list ->
        if open_only, do: Enum.filter(list, & &1.open), else: list
      end)

    output =
      if use_json do
        results
        |> Enum.map(&format_json_map/1)
        |> encode_json(pretty)
      else
        render_table(results, verbose)
      end

    if is_binary(out_file) do
      out_file |> Path.dirname() |> File.mkdir_p!()
      File.write!(out_file, output <> "\n")
      IO.puts(:stderr, "[+] Saved #{length(results)} result(s) to #{out_file}")
    else
      if not use_json, do: IO.puts(:stderr, "")
      IO.puts(output)
    end
  end

  # ---------------- host & CIDR parsing ----------------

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

      # FIX: refuse to expand absurdly large CIDRs instead of OOM-ing
      if Enum.count(range) > @max_hosts do
        IO.puts(:stderr, "[!] CIDR #{ip_str}/#{prefix_str} expands to #{Enum.count(range)} hosts (cap #{@max_hosts}) — skipped")
        []
      else
        Enum.map(range, fn addr ->
          "#{addr >>> 24 &&& 0xFF}.#{addr >>> 16 &&& 0xFF}.#{addr >>> 8 &&& 0xFF}.#{addr &&& 0xFF}"
        end)
      end
    else
      _ ->
        IO.puts(:stderr, "[!] Invalid CIDR specification ignored: #{ip_str}/#{prefix_str}")
        []
    end
  end

  # ---------------- port parsing ----------------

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

  defp ssl_base_opts(host_str, timeout) do
    base = [mode: :binary, active: false, verify: :verify_none, depth: 3, timeout: timeout]

    case :inet.parse_address(String.to_charlist(host_str)) do
      {:ok, _} -> base
      _ -> Keyword.put(base, :server_name_indication, String.to_charlist(host_str))
    end
  end

  # ---------------- per-port scan ----------------

  defp scan_port(host_str, host_cl, port, timeout) do
    case :gen_tcp.connect(host_cl, port, [:binary, active: false, send_timeout: timeout], timeout) do
      {:ok, socket} ->
        # FIX: single TLS connection — try_tls now performs the handshake,
        # cert extraction, AND the HTTP probe on the same socket. No more
        # second handshake that can fail and downgrade the result to
        # "TLS service (no HTTP banner)". The plain TCP socket is closed
        # right away since it's never usable after the TLS handshake.
        :gen_tcp.close(socket)
        tls = try_tls(host_str, host_cl, port, timeout)

        if tls.enabled do
          %{
            host: host_str,
            port: port,
            open: true,
            service: identify_service(port, tls.banner, true),
            banner: tls.banner,
            http: tls.http,
            tls: Map.delete(tls, [:banner, :http])
          }
        else
          # Not TLS: reconnect plain TCP for banner grabbing (the original
          # socket was closed; a TLS handshake attempt leaves it unusable
          # on most servers anyway, so a fresh connect is the honest option).
          banner_result = with {:ok, sock} <- :gen_tcp.connect(host_cl, port, [:binary, active: false], timeout),
                               {banner, http_info} <- grab_tcp_info(sock, host_str, timeout) do
            :gen_tcp.close(sock)
            {banner, http_info}
          else
            _ -> {"No banner returned", nil}
          end

          {banner, http_info} = banner_result

          %{
            host: host_str,
            port: port,
            open: true,
            service: identify_service(port, banner, false),
            banner: banner,
            http: http_info,
            tls: %{enabled: false}
          }
        end

      {:error, reason} ->
        %{host: host_str, port: port, open: false, error: inspect(reason), banner: nil, http: nil, tls: nil}
    end
  end

  # -------- TLS upgrade with SNI, weak version detection & HTTP probe on same socket --------
  defp try_tls(host_str, host_cl, port, timeout) do
    opts = ssl_base_opts(host_str, timeout)

    case :ssl.connect(host_cl, port, opts, timeout) do
      {:ok, ssl_sock} ->
        {proto_version, proto_str} =
          case :ssl.connection_information(ssl_sock, [:protocol, :selected_cipher_suite]) do
            {:ok, info} ->
              p = Keyword.get(info, :protocol, :unknown)
              s = format_cipher(Keyword.get(info, :selected_cipher_suite))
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

        # FIX: probe HTTP on the SAME ssl socket before closing it
        probe = "HEAD / HTTP/1.1\r\nHost: #{host_str}\r\nUser-Agent: NIPTO/2.0\r\nConnection: close\r\n\r\n"

        {banner, http_info} =
          with :ok <- :ssl.send(ssl_sock, probe),
               {:ok, data} <- recv_all_ssl(ssl_sock, timeout, "") do
            {clean_banner(data), parse_http_headers(data, true)}
          else
            _ -> {"TLS service (no HTTP banner)", nil}
          end

        :ssl.close(ssl_sock)

        %{
          enabled: true,
          protocol: proto_str,
          version: proto_version,
          weak: weak_tls,
          cert: cert_info,
          banner: banner,
          http: http_info
        }

      {:error, _reason} ->
        %{enabled: false}
    end
  end

  # FIX: human-readable cipher for both TLS 1.3 maps and legacy tuples
  defp format_cipher(%{cipher: cipher} = suite) when is_atom(cipher) do
    case {suite[:key_exchange], suite[:mac]} do
      {nil, nil} -> to_string(cipher)
      {kex, _} when is_atom(kex) -> "#{kex}_#{cipher}"
      _ -> to_string(cipher)
    end
  end

  defp format_cipher({:tls13, %{cipher: cipher}}) when is_atom(cipher), do: "TLS13-#{cipher}"
  defp format_cipher({kex, cipher, mac, _prf}) when is_atom(cipher), do: "#{kex}_#{cipher}_#{mac}"
  defp format_cipher(other), do: inspect(other)

  # -------- certificate field extraction --------
  defp empty_cert do
    %{cn: nil, sans: [], not_before: nil, not_after: nil, expired: nil, days_remaining: nil}
  end

  # FIX: distinguish "cert present but unparseable" from "no cert"
  defp unreadable_cert do
    %{cn: nil, sans: [], not_before: nil, not_after: nil, expired: nil, days_remaining: nil, unreadable: true}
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
    _ -> unreadable_cert()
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

  # -------- banner & HTTP header grabbing (plain TCP) --------
  defp grab_tcp_info(socket, host, timeout) do
    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, data} ->
        {clean_banner(data), parse_http_headers(data, false)}

      {:error, _} ->
        probe = "HEAD / HTTP/1.1\r\nHost: #{host}\r\nUser-Agent: NIPTO/2.0\r\nConnection: close\r\n\r\n"

        with :ok <- :gen_tcp.send(socket, probe),
             {:ok, data} <- recv_all_tcp(socket, timeout, "") do
          {clean_banner(data), parse_http_headers(data, false)}
        else
          _ -> {"No banner returned", nil}
        end
    end
  end

  # FIX: recv loops now enforce both a byte cap and a chunk cap so a
  # server trickling data can no longer keep the scan alive indefinitely.
  defp recv_all_tcp(socket, timeout, acc, chunks \\ 0)

  defp recv_all_tcp(socket, timeout, acc, chunks)
       when chunks >= @max_recv_chunks or byte_size(acc) >= @max_recv_bytes do
    {:ok, acc}
  end

  defp recv_all_tcp(socket, timeout, acc, chunks) do
    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, chunk} -> recv_all_tcp(socket, 300, acc <> chunk, chunks + 1)
      {:error, :closed} when acc != "" -> {:ok, acc}
      {:error, :timeout} when acc != "" -> {:ok, acc}
      err -> err
    end
  end

  defp recv_all_ssl(ssl_sock, timeout, acc, chunks \\ 0)

  defp recv_all_ssl(ssl_sock, timeout, acc, chunks)
       when chunks >= @max_recv_chunks or byte_size(acc) >= @max_recv_bytes do
    {:ok, acc}
  end

  defp recv_all_ssl(ssl_sock, timeout, acc, chunks) do
    case :ssl.recv(ssl_sock, 0, timeout) do
      {:ok, chunk} -> recv_all_ssl(ssl_sock, 300, acc <> chunk, chunks + 1)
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
        |> Enum.reduce_while(%{}, fn line, acc ->
          case String.split(line, ":", parts: 2) do
            [k, v] -> {:cont, Map.put(acc, String.downcase(String.trim(k)), String.trim(v))}
            _ -> {:cont, acc}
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

  # FIX: String.slice/3 is deprecated — use ranges everywhere
  defp clean_banner(data) do
    if String.valid?(data) do
      data
      |> String.replace(~r/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/, "")
      |> String.split(~r/\r?\n/, trim: true)
      |> Enum.take(2)
      |> Enum.join(" | ")
      |> String.slice(0..119)
    else
      "<binary data: #{byte_size(data)} bytes>"
    end
  end

  # -------- service identification --------
  defp identify_service(port, banner, tls_enabled) do
    b = banner || ""

    cond do
      tls_enabled and String.starts_with?(b, "HTTP/") -> "HTTPS"
      tls_enabled -> "TLS/SSL"
      String.starts_with?(b, "SSH-") -> "SSH"
      String.starts_with?(b, "HTTP/") -> "HTTP"
      String.starts_with?(b, "220") and port == 21 -> "FTP"
      String.starts_with?(b, "220") and port in [25, 587, 465] -> "SMTP"
      String.starts_with?(b, "+OK") -> "POP3"
      String.starts_with?(b, "* OK") -> "IMAP"
      true -> "Unknown"
    end
  end

  # ---------------- output ----------------

  defp format_json_map(r) do
    %{
      host: r.host,
      port: r.port,
      open: r.open,
      service: Map.get(r, :service),
      banner: r.banner,
      http: Map.get(r, :http),
      error: Map.get(r, :error),
      tls:
        case r.tls do
          %{enabled: true} = t -> %{enabled: true, protocol: t.protocol, weak: t.weak, cert: t.cert}
          _ -> %{enabled: false}
        end
    }
  end

  defp encode_json(term, pretty) do
    term
    |> do_encode(pretty, 0)
    |> IO.iodata_to_binary()
  end

  defp do_encode(%{} = m, _pretty, _level) when map_size(m) == 0, do: "{}"

  defp do_encode(%{} = m, false, _level) do
    entries =
      Enum.map_join(m, ",", fn {k, v} ->
        "\"#{k}\":#{do_encode(v, false, 0)}"
      end)

    "{#{entries}}"
  end

  defp do_encode(%{} = m, true, level) do
    indent = String.duplicate("  ", level + 1)
    closing = String.duplicate("  ", level)

    entries =
      m
      |> Enum.sort_by(fn {k, _} -> to_string(k) end)
      |> Enum.map_join(",\n", fn {k, v} ->
        "#{indent}\"#{k}\": #{do_encode(v, true, level + 1)}"
      end)

    "{\n#{entries}\n#{closing}}"
  end

  defp do_encode([], _pretty, _level), do: "[]"

  defp do_encode(list, false, _level) when is_list(list) do
    "[#{Enum.map_join(list, ",", &do_encode(&1, false, 0))}]"
  end

  defp do_encode(list, true, level) when is_list(list) do
    indent = String.duplicate("  ", level + 1)
    closing = String.duplicate("  ", level)

    items = Enum.map_join(list, ",\n", fn item -> "#{indent}#{do_encode(item, true, level + 1)}" end)
    "[\n#{items}\n#{closing}]"
  end

  defp do_encode(nil, _pretty, _level), do: "null"
  defp do_encode(true, _pretty, _level), do: "true"
  defp do_encode(false, _pretty, _level), do: "false"
  defp do_encode(v, _pretty, _level) when is_integer(v), do: Integer.to_string(v)
  defp do_encode(v, _pretty, _level) when is_float(v), do: Float.to_string(v)
  defp do_encode(v, _pretty, _level) when is_atom(v) and not is_boolean(v), do: "\"#{Atom.to_string(v)}\""

  defp do_encode(v, _pretty, _level) when is_binary(v) do
    escaped =
      v
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")
      |> String.replace("\r", "\\r")
      |> String.replace("\n", "\\n")
      |> String.replace("\t", "\\t")
      |> String.replace(~r/[\x00-\x1F]/, fn <<c>> -> "\\u#{c |> Integer.to_string(16) |> String.pad_leading(4, "0")}" end)

    "\"#{escaped}\""
  end

  defp do_encode(v, _pretty, _level), do: "\"#{inspect(v)}\""

  defp render_table(results, verbose) do
    if results == [] do
      "No open ports found."
    else
      header =
        String.pad_trailing("HOST", 18) <>
          String.pad_trailing("PORT", 7) <>
          String.pad_trailing("SVC", 9) <>
          String.pad_trailing("TLS / CERT", 60) <> "BANNER / SECURITY AUDIT"

      divider = String.duplicate("-", 150)

      rows =
        Enum.map(results, fn r ->
          host_col = String.pad_trailing(short(r.host, 17), 18)

          if r.open do
            tls_str = format_tls_column(r.tls)

            san_suffix =
              case r.tls do
                %{enabled: true, cert: %{sans: [_ | _] = sans}} ->
                  " [SANs: #{Enum.take(sans, 2) |> Enum.join(", ")}#{if length(sans) > 2, do: ", ...", else: ""}]"

                _ ->
                  ""
              end

            sec_suffix =
              case r.http do
                %{missing_security_headers: [_ | _] = missing} when verbose ->
                  " [Missing: #{Enum.join(missing, ", ")}]"

                %{missing_security_headers: [_ | _] = missing} ->
                  " [Missing #{length(missing)} sec headers]"

                _ ->
                  ""
              end

            redir_suffix =
              case r.http do
                %{redirect: loc} when is_binary(loc) -> " -> #{loc}"
                _ -> ""
              end

            detail = short("#{r.banner || ""}#{redir_suffix}#{san_suffix}#{sec_suffix}", 62)

            host_col <>
              String.pad_trailing(Integer.to_string(r.port), 7) <>
              String.pad_trailing(r.service || "Unknown", 9) <>
              String.pad_trailing(tls_str, 60) <>
              detail
          else
            host_col <>
              String.pad_trailing(Integer.to_string(r.port), 7) <>
              String.pad_trailing("closed", 9) <>
              String.pad_trailing("-", 60) <> (r.error || "")
          end
        end)

      Enum.join([header, divider | rows], "\n")
    end
  end

  # FIX: certs that exist but failed to parse now show as [CERT?]
  # instead of being indistinguishable from "no cert at all"
  defp format_tls_column(%{enabled: true, protocol: proto, weak: weak, cert: cert}) do
    weak_tag = if weak, do: " [WEAK TLS]", else: ""

    warn_tag =
      cond do
        match?(%{unreadable: true}, cert) ->
          " [CERT?]"

        match?(%{expired: true}, cert) ->
          " [EXPIRED]"

        match?(%{expired: false, days_remaining: d}, cert) and is_integer(cert.days_remaining) and cert.days_remaining <= @expiry_warn_days ->
          " [EXPIRES IN #{cert.days_remaining}d]"

        true ->
          ""
      end

    case cert do
      %{cn: cn, not_after: na} when is_binary(cn) ->
        "✓ #{short(proto, 18)} CN=#{short(cn, 13)} exp=#{na || "?"}#{weak_tag}#{warn_tag}"

      %{not_after: na} when is_binary(na) ->
        "✓ #{short(proto, 20)} (no CN) exp=#{na}#{weak_tag}#{warn_tag}"

      _ ->
        "✓ #{short(proto, 27)} (no cert)#{weak_tag}#{warn_tag}"
    end
  end

  defp format_tls_column(_), do: "-"

  # FIX: String.slice/3 → range-based slicing
  defp short(s, max) when is_binary(s), do: String.slice(s, 0..(max - 1)//1)
  defp short(other, max), do: other |> to_string() |> String.slice(0..(max - 1)//1)
end

Nipto.main(System.argv())
