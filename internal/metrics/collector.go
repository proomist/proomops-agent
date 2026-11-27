// Package metrics, Linux /proc, df, systemd ve isteğe bağlı Docker verilerini
// toplayarak protocol.Metrics yapısına dönüştürür (M4-AJN-04).
package metrics

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/proomist/proomops-agent/protocol"
)

// CPUTicks, /proc/stat toplu cpu satırı sayaçlarıdır.
type CPUTicks struct {
	User    uint64
	Nice    uint64
	System  uint64
	Idle    uint64
	IOWait  uint64
	IRQ     uint64
	SoftIRQ uint64
	Steal   uint64
}

func (c CPUTicks) total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
}

func (c CPUTicks) idleTotal() uint64 {
	return c.Idle + c.IOWait
}

// ComputeCPUPercent, iki CPUTicks örneği arasındaki CPU kullanım yüzdesini (0..100) hesaplar.
func ComputeCPUPercent(prev, curr CPUTicks) float64 {
	pt := prev.total()
	ct := curr.total()
	if ct <= pt {
		return 0
	}
	totalDelta := float64(ct - pt)
	idleDelta := float64(curr.idleTotal() - prev.idleTotal())
	if idleDelta > totalDelta {
		return 0
	}
	return ((totalDelta - idleDelta) / totalDelta) * 100.0
}

// Collector, önceki CPU örneğini saklayarak delta tabanlı metrik toplar.
type Collector struct {
	mu       sync.Mutex
	prevCPU  *CPUTicks
	procRoot string
}

// NewCollector, varsayılan /proc kökünden okuyan bir Collector oluşturur.
func NewCollector() *Collector {
	return &Collector{procRoot: "/proc"}
}

// Collect, anlık sistem metriklerini toplar (hata veren alt bölümler boş bırakılır).
func (c *Collector) Collect(ctx context.Context) protocol.Metrics {
	m := protocol.Metrics{
		CollectedAt: time.Now().Unix(),
		Disks:       []protocol.DiskMountUsage{},
		Net:         []protocol.NetInterfaceStats{},
		Services:    []protocol.SystemdService{},
	}

	if b, err := os.ReadFile(c.procRoot + "/stat"); err == nil {
		if ticks, ok := ParseProcStatCPU(string(b)); ok {
			c.mu.Lock()
			if c.prevCPU != nil {
				m.CPUUsagePercent = ComputeCPUPercent(*c.prevCPU, ticks)
			}
			t := ticks
			c.prevCPU = &t
			c.mu.Unlock()
		}
	}

	if b, err := os.ReadFile(c.procRoot + "/loadavg"); err == nil {
		if la, ok := ParseProcLoadAvg(string(b)); ok {
			m.Load = la
		}
	}

	if b, err := os.ReadFile(c.procRoot + "/meminfo"); err == nil {
		m.Memory = ParseProcMemInfo(string(b))
	}

	if b, err := os.ReadFile(c.procRoot + "/net/dev"); err == nil {
		m.Net = ParseProcNetDev(string(b))
	}

	if out, err := runCmd(ctx, 5*time.Second, "df", "-P", "-B1"); err == nil {
		m.Disks = ParseDF(out)
	}

	if out, err := runCmd(ctx, 5*time.Second, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"); err == nil {
		m.Services = ParseSystemdUnits(out)
	}

	m.Docker = collectDocker(ctx)
	return m
}

func runCmd(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// #nosec G204 -- yalnızca sabit df, systemctl ve docker komutları çağrılır
	out, err := exec.CommandContext(cctx, name, args...).Output()
	return string(out), err
}

func collectDocker(ctx context.Context) *protocol.DockerStatus {
	if _, err := exec.LookPath("docker"); err != nil {
		return &protocol.DockerStatus{Status: "not_installed"}
	}
	out, err := runCmd(ctx, 5*time.Second, "docker", "ps", "-a", "--format", "{{json .}}")
	if err != nil {
		return &protocol.DockerStatus{Status: "permission_denied"}
	}
	return &protocol.DockerStatus{
		Status:     "available",
		Containers: ParseDockerPS(out),
	}
}

// ParseProcStatCPU, /proc/stat içindeki ilk "cpu " satırını ayrıştırır.
func ParseProcStatCPU(content string) (CPUTicks, bool) {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return CPUTicks{}, false
		}
		parse := func(idx int) uint64 {
			if idx >= len(fields) {
				return 0
			}
			v, _ := strconv.ParseUint(fields[idx], 10, 64)
			return v
		}
		return CPUTicks{
			User:    parse(1),
			Nice:    parse(2),
			System:  parse(3),
			Idle:    parse(4),
			IOWait:  parse(5),
			IRQ:     parse(6),
			SoftIRQ: parse(7),
			Steal:   parse(8),
		}, true
	}
	return CPUTicks{}, false
}

// ParseProcLoadAvg, /proc/loadavg satırını ayrıştırır.
func ParseProcLoadAvg(content string) (protocol.LoadAverage, bool) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return protocol.LoadAverage{}, false
	}
	one, err1 := strconv.ParseFloat(fields[0], 64)
	five, err2 := strconv.ParseFloat(fields[1], 64)
	fifteen, err3 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return protocol.LoadAverage{}, false
	}
	la := protocol.LoadAverage{
		OneMinute:      one,
		FiveMinutes:    five,
		FifteenMinutes: fifteen,
	}
	if len(fields) >= 4 {
		if parts := strings.Split(fields[3], "/"); len(parts) == 2 {
			la.RunningTasks, _ = strconv.Atoi(parts[0])
			la.TotalTasks, _ = strconv.Atoi(parts[1])
		}
	}
	return la, true
}

// ParseProcMemInfo, /proc/meminfo içinden bellek ve takas değerlerini (bayt) okur.
func ParseProcMemInfo(content string) protocol.MemoryStats {
	var mem protocol.MemoryStats
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		valKB, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		valBytes := valKB * 1024
		switch fields[0] {
		case "MemTotal:":
			mem.TotalBytes = valBytes
		case "MemAvailable:":
			mem.AvailableBytes = valBytes
		case "SwapTotal:":
			mem.SwapTotalBytes = valBytes
		case "SwapFree:":
			mem.SwapFreeBytes = valBytes
		}
	}
	if mem.TotalBytes > mem.AvailableBytes {
		mem.UsedBytes = mem.TotalBytes - mem.AvailableBytes
	}
	return mem
}

// ParseProcNetDev, /proc/net/dev çıktısından arayüz sayaçlarını okur.
func ParseProcNetDev(content string) []protocol.NetInterfaceStats {
	out := []protocol.NetInterfaceStats{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out = append(out, protocol.NetInterfaceStats{
			Name:    iface,
			RxBytes: rx,
			TxBytes: tx,
		})
	}
	return out
}

// ParseDF, `df -P -B1` çıktısını ayrıştırır.
func ParseDF(content string) []protocol.DiskMountUsage {
	out := []protocol.DiskMountUsage{}
	sc := bufio.NewScanner(strings.NewReader(content))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		fs := fields[0]
		if fs == "tmpfs" || fs == "devtmpfs" || fs == "overlay" {
			continue
		}
		total, err1 := strconv.ParseUint(fields[1], 10, 64)
		used, err2 := strconv.ParseUint(fields[2], 10, 64)
		avail, err3 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		out = append(out, protocol.DiskMountUsage{
			Filesystem:     fs,
			MountPoint:     fields[5],
			TotalBytes:     total,
			UsedBytes:      used,
			AvailableBytes: avail,
		})
	}
	return out
}

// ParseSystemdUnits, `systemctl list-units --plain --no-legend` çıktısını ayrıştırır.
func ParseSystemdUnits(content string) []protocol.SystemdService {
	out := []protocol.SystemdService{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		desc := ""
		if len(fields) > 4 {
			desc = strings.Join(fields[4:], " ")
		}
		out = append(out, protocol.SystemdService{
			Name:        fields[0],
			ActiveState: fields[2],
			SubState:    fields[3],
			Description: desc,
		})
	}
	return out
}

// ParseDockerPS, `docker ps -a --format '{{json .}}'` satırlarını ayrıştırır.
func ParseDockerPS(content string) []protocol.DockerContainer {
	out := []protocol.DockerContainer{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var raw struct {
			ID     string `json:"ID"`
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			State  string `json:"State"`
			Status string `json:"Status"`
			Ports  string `json:"Ports"`
			Labels string `json:"Labels"`
		}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue
		}
		var ports []string
		if raw.Ports != "" {
			for _, p := range strings.Split(raw.Ports, ",") {
				if tp := strings.TrimSpace(p); tp != "" {
					ports = append(ports, tp)
				}
			}
		}
		out = append(out, protocol.DockerContainer{
			ID:     raw.ID,
			Name:   raw.Names,
			Image:  raw.Image,
			State:  raw.State,
			Status: raw.Status,
			Ports:  ports,
		})
	}
	return out
}
