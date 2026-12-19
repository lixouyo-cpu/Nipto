# Save the script, then run:

# Single host, common web ports:
elixir nipto.exs --host example.com --ports 80,443,8443

# CIDR sweep of SSH/web, JSON to file (auto-pretty), open-only:
elixir nipto.exs --host 192.168.1.0/24 --ports 22,80,443 -c 100 -f scan.json

# Full 1-1024 range on one host, table output, show closed too:
elixir nipto.exs --host router.local -p 1-1024 -t 3000 --table --all

# Multiple hosts, pretty JSON to stdout:
elixir nipto.exs --host host1.local,host2.local -p 443,8443 --json --pretty
