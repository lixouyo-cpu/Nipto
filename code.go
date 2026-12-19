type ScanType string

const (
	ScanSYN  ScanType = "syn"
	ScanFIN  ScanType = "fin"
	ScanNULL ScanType = "null"
	ScanXmas ScanType = "xmas"
	ScanConn ScanType = "connect"
)

type SynResult struct {
	Host  string    `json:"host"`
	Port  int       `json:"port"`
	State PortState `json:"state"`
	// TTL/Window of the SYN-ACK — useful for OS fingerprinting hints
	TTL    uint8  `json:"ttl,omitempty"`
	Window uint16 `json:"window,omitempty"`
	Banner string `json:"banner,omitempty"`
}
