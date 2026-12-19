		go func(j struct{ ip net.IP; host string; port int }) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			switch ScanType(*scanType) {
			case ScanSYN:
				s.synProbe(j.ip, j.host, j.port)
			case ScanFIN, ScanNULL, ScanXmas:
				s.flagProbe(j.ip, j.host, j.port, *scanType)
			case ScanConn:
				s.connectProbe(j.host, j.port, *timeoutMs)
			default:
				fmt.Fprintf(os.Stderr, "[!] unknown scan type %q\n", *scanType)
				os.Exit(1)
			}
		}(job)
