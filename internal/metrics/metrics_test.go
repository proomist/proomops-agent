package metrics

import "testing"

func TestParseProcParsers(t *testing.T) {
	t1, ok := ParseProcStatCPU("cpu  100 0 50 850 0 0 0 0 0 0\n")
	if !ok {
		t.Fatal("cpu satırı okunamadı")
	}
	t2, ok := ParseProcStatCPU("cpu  150 0 50 900 0 0 0 0 0 0\n")
	if !ok {
		t.Fatal("cpu satırı 2 okunamadı")
	}
	pct := ComputeCPUPercent(t1, t2)
	if pct < 49.9 || pct > 50.1 {
		t.Fatalf("CPU yüzdesi %f, beklenen 50.0", pct)
	}

	la, ok := ParseProcLoadAvg("0.42 0.31 0.25 2/318 12345\n")
	if !ok || la.OneMinute != 0.42 || la.RunningTasks != 2 || la.TotalTasks != 318 {
		t.Fatalf("loadavg hatalı: %+v", la)
	}

	mem := ParseProcMemInfo("MemTotal:       1000 kB\nMemAvailable:    250 kB\nSwapTotal:       500 kB\nSwapFree:        400 kB\n")
	if mem.TotalBytes != 1000*1024 || mem.UsedBytes != 750*1024 {
		t.Fatalf("meminfo hatalı: %+v", mem)
	}

	nets := ParseProcNetDev("Inter-|...\n lo: 1 0 0 0 0 0 0 0 1 0\n eth0: 1024 1 0 0 0 0 0 0 2048 2\n")
	if len(nets) != 1 || nets[0].Name != "eth0" || nets[0].RxBytes != 1024 || nets[0].TxBytes != 2048 {
		t.Fatalf("net/dev hatalı: %+v", nets)
	}
}

func TestParseDFAndSystemdAndDocker(t *testing.T) {
	dfOut := "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /\ntmpfs 100 0 100 0% /tmp\n"
	disks := ParseDF(dfOut)
	if len(disks) != 1 || disks[0].MountPoint != "/" || disks[0].UsedBytes != 400 {
		t.Fatalf("df hatalı: %+v", disks)
	}

	svcs := ParseSystemdUnits("nginx.service loaded active running A high performance web server\n")
	if len(svcs) != 1 || svcs[0].Name != "nginx.service" || svcs[0].SubState != "running" {
		t.Fatalf("systemd hatalı: %+v", svcs)
	}

	dk := ParseDockerPS(`{"ID":"abc","Names":"web","Image":"nginx:latest","State":"running","Status":"Up 2h","Ports":"0.0.0.0:80->80/tcp"}`)
	if len(dk) != 1 || dk[0].Name != "web" || len(dk[0].Ports) != 1 {
		t.Fatalf("docker hatalı: %+v", dk)
	}
}
