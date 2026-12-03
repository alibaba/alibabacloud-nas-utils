package stats

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"alinas-go/internal/config"
)

var (
	mu         sync.Mutex
	timestamps = map[string]time.Time{}
)

func Init() {
	mu.Lock()
	defer mu.Unlock()
	timestamps = map[string]time.Time{}
	timestamps["mount_start"] = time.Now()
}

func Clear() {
	mu.Lock()
	defer mu.Unlock()
	timestamps = map[string]time.Time{}
}

func Record(key string) {
	now := time.Now()
	mu.Lock()
	timestamps[key] = now
	mu.Unlock()
	config.Log().Debugf("[mount_stat] %s", key)
}

func RecordCall(name string, fn func()) {
	Record(name + "_start")
	fn()
	Record(name + "_end")
}

func get(key string) (time.Time, bool) {
	mu.Lock()
	defer mu.Unlock()
	t, ok := timestamps[key]
	return t, ok
}

func Has(key string) bool {
	mu.Lock()
	defer mu.Unlock()
	_, ok := timestamps[key]
	return ok
}

func Latency(name string, endKey string) float64 {
	if endKey == "" {
		start, ok1 := get(name + "_start")
		end, ok2 := get(name + "_end")
		if !ok1 || !ok2 {
			return 0
		}
		return end.Sub(start).Seconds() * 1000
	}
	start, ok1 := get(name)
	end, ok2 := get(endKey)
	if !ok1 || !ok2 {
		return 0
	}
	return end.Sub(start).Seconds() * 1000
}

func CompleteTLS(dns, mountpoint string) {
	if !Has("nfs_mount_end") {
		return
	}
	config.Log().Infof("mount_latency_statistics:\t"+
		"protocol: tls\t"+
		"remote_mnt: %s\t"+
		"local_dir: %s\t"+
		"lock_alinas_latency: %.3f\t"+
		"choose_proxy_addr_latency: %.3f\t"+
		"resolve_dns_latency: %.3f\t"+
		"get_clientaddr_latency: %.3f\t"+
		"create_certificate_latency: %.3f\t"+
		"preparation_latency: %.3f\t"+
		"stunnel_startup_latency: %.3f\t"+
		"nfs_mount_latency: %.3f\t"+
		"total_latency: %.3f",
		dns,
		mountpoint,
		Latency("lock_alinas", ""),
		Latency("choose_proxy_addr", ""),
		Latency("resolve_dns", ""),
		Latency("get_clientaddr", ""),
		Latency("create_certificate", ""),
		Latency("mount_start", "stunnel_start"),
		Latency("stunnel_start", "proxy_ready"),
		Latency("proxy_ready", "nfs_mount_end"),
		Latency("mount_start", "nfs_mount_end"),
	)
}

func DumpAll() {
	mu.Lock()
	startKeys := make([]string, 0, len(timestamps))
	for k := range timestamps {
		if strings.HasSuffix(k, "_start") {
			startKeys = append(startKeys, k)
		}
	}
	mu.Unlock()
	if len(startKeys) == 0 {
		Clear()
		return
	}

	sort.Slice(startKeys, func(i, j int) bool {
		ti, _ := get(startKeys[i])
		tj, _ := get(startKeys[j])
		return ti.Before(tj)
	})

	type step struct {
		name    string
		started time.Time
		latency float64
	}
	steps := make([]step, 0, len(startKeys))
	for _, sk := range startKeys {
		base := sk[:len(sk)-len("_start")]
		ek := base + "_end"
		end, ok := get(ek)
		start, _ := get(sk)
		if !ok {
			continue
		}
		steps = append(steps, step{
			name:    base,
			started: start,
			latency: end.Sub(start).Seconds() * 1000,
		})
	}
	if len(steps) == 0 {
		Clear()
		return
	}

	sort.Slice(steps, func(i, j int) bool {
		return steps[i].started.Before(steps[j].started)
	})

	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		parts = append(parts, fmt.Sprintf("%s=%.1fms", s.name, s.latency))
	}

	var totalLatency float64
	for _, k := range []string{"main_start", "mount_start"} {
		endKey := k[:len(k)-len("_start")] + "_end"
		if start, ok1 := get(k); ok1 {
			if end, ok2 := get(endKey); ok2 {
				totalLatency = end.Sub(start).Seconds() * 1000
				break
			}
		}
	}
	config.Log().Infof("mount_step_latency_summary: total=%.1fms, steps=[%s]",
		totalLatency, strings.Join(parts, ", "))
	Clear()
}
