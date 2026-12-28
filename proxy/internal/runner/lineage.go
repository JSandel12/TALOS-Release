package runner

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type Proc struct {
	PID   int
	PPID  int
	Comm  string
	Files []string
	Socks []Sock
}

type Sock struct {
	Inode  string
	Remote string
}

type Snapshot struct {
	Procs map[int]*Proc
	Order []int
	socks map[string]int
}

func ParseSnapshot(text string) *Snapshot {
	s := &Snapshot{Procs: map[int]*Proc{}, socks: map[string]int{}}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "P":
			if len(f) < 3 {
				continue
			}
			pid, err := strconv.Atoi(f[1])
			if err != nil {
				continue
			}
			ppid, _ := strconv.Atoi(f[2])
			comm := ""
			if len(f) > 3 {
				comm = strings.Join(f[3:], " ")
			}
			if _, ok := s.Procs[pid]; !ok {
				s.Order = append(s.Order, pid)
			}
			s.Procs[pid] = &Proc{PID: pid, PPID: ppid, Comm: comm}
		case "F":
			if len(f) < 3 {
				continue
			}
			if pid, err := strconv.Atoi(f[1]); err == nil {
				if p := s.Proc(pid); p != nil {
					p.Files = append(p.Files, strings.Join(f[2:], " "))
				}
			}
		case "S":
			if len(f) < 3 {
				continue
			}
			pid, err := strconv.Atoi(f[1])
			if err != nil {
				continue
			}
			remote := "-"
			if len(f) > 3 {
				remote = f[3]
			}

			inode := strings.TrimSuffix(strings.TrimPrefix(f[2], "["), "]")
			if p := s.Proc(pid); p != nil {
				p.Socks = append(p.Socks, Sock{Inode: inode, Remote: remote})
				s.socks[inode] = pid
			}

		}
	}
	return s
}

func (s *Snapshot) Proc(pid int) *Proc {
	if s == nil {
		return nil
	}
	return s.Procs[pid]
}

func (s *Snapshot) Lineage(pid int) []int {
	if s == nil {
		return nil
	}
	var out []int
	seen := map[int]bool{}
	for p := pid; p != 0 && !seen[p]; {
		out = append(out, p)
		seen[p] = true
		proc := s.Procs[p]
		if proc == nil {
			break
		}
		p = proc.PPID
	}
	return out
}

func (s *Snapshot) OwnerOfSocket(inode string) (int, bool) {
	if s == nil {
		return 0, false
	}
	pid, ok := s.socks[inode]
	return pid, ok
}

func (s *Snapshot) Attribute(inode string, sensitive func(path string) bool) (owner, via int, ok bool) {
	owner, ok = s.OwnerOfSocket(inode)
	if !ok {
		return 0, 0, false
	}
	for _, pid := range s.Lineage(owner) {
		p := s.Procs[pid]
		if p == nil {
			continue
		}
		for _, f := range p.Files {
			if sensitive(f) {
				return owner, pid, true
			}
		}
	}
	return owner, 0, true
}

func (s *Snapshot) SensitiveReaders(sensitive func(path string) bool) []int {
	var out []int
	for _, pid := range s.Order {
		p := s.Procs[pid]
		if p == nil {
			continue
		}
		for _, f := range p.Files {
			if sensitive(f) {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}

func SensitivePath(p string) bool {
	q := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))

	if i := strings.LastIndex(q, "/"); i >= 0 {
		base := q[i+1:]
		for _, benign := range []string{".example", ".sample", ".template", ".dist"} {
			if strings.Contains(base, benign) {
				return false
			}
		}
	}
	for _, pat := range []string{"/.env", "/.npmrc", "/.pypirc", "/.netrc", "/.git-credentials",
		"/.aws/credentials", "/.kube/config", "/.docker/config.json", "/id_rsa", "/id_ed25519",
		"/.ssh/", "/secrets", "/credentials"} {
		if strings.Contains(q, pat) {
			return true
		}
	}
	return strings.HasSuffix(q, ".pem") || strings.HasSuffix(q, ".key")
}

func ParseSocketTable(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		inode := f[9]
		if inode == "0" {
			continue
		}
		if addr, ok := DecodeKernelAddr(f[2]); ok {
			out[inode] = addr
		}
	}
	return out
}

func DecodeKernelAddr(s string) (string, bool) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok || len(portHex) != 4 {
		return "", false
	}
	port, err := strconv.ParseUint(portHex, 16, 32)
	if err != nil {
		return "", false
	}
	if len(host) != 8 {
		return "v6:" + strings.ToLower(host) + ":" + strconv.FormatUint(port, 10), true
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(host[i*2:i*2+2], 16, 8)
		if err != nil {
			return "", false
		}
		b[3-i] = byte(v)
	}
	return fmt.Sprintf("%d.%d.%d.%d:%d", b[0], b[1], b[2], b[3], port), true
}

func (s *Snapshot) ResolvePeers(table map[string]string) {
	if s == nil {
		return
	}
	for _, pid := range s.Order {
		p := s.Procs[pid]
		if p == nil {
			continue
		}
		for i := range p.Socks {
			if peer, ok := table[p.Socks[i].Inode]; ok {
				p.Socks[i].Remote = peer
			}
		}
	}
}

func procSnapshot(container string) *Snapshot {
	if container == "" {
		return nil
	}
	out, err := exec.Command("docker", "exec", container, "sh", "-c", procSnapshotCmd).Output()
	if err != nil {
		return nil
	}
	s := ParseSnapshot(string(out))

	if table, err := exec.Command("docker", "exec", container, "cat",
		"/proc/net/tcp", "/proc/net/tcp6").Output(); err == nil {
		s.ResolvePeers(ParseSocketTable(string(table)))
	}
	return s
}

func reportLineage(container, session string) {
	if os.Getenv("TALOS_LINEAGE") == "" {
		return
	}
	s := procSnapshot(container)
	if s == nil {
		return
	}
	readers := s.SensitiveReaders(SensitivePath)
	inherited := 0
	for _, pid := range readers {
		if lin := s.Lineage(pid); len(lin) > 1 {
			inherited++
		}
	}
	fmt.Fprintf(os.Stderr, `{"event":"lineage_sampled","processes":%d,"sensitive_readers":%d,"via_ancestor":%d,"session":%q,"route":"runner"}`+"\n",
		len(s.Procs), len(readers), inherited, session)
}

const procSnapshotCmd = `set -eu
for d in /proc/[0-9]*; do
  pid=${d#/proc/}
  [ -r "$d/stat" ] || continue
  ppid=$(awk '{print $4}' "$d/stat" 2>/dev/null || echo 0)
  comm=$(cat "$d/comm" 2>/dev/null || echo "?")
  echo "P $pid $ppid $comm"
  for fd in "$d"/fd/*; do
    [ -e "$fd" ] || continue
    tgt=$(readlink "$fd" 2>/dev/null) || continue
    case "$tgt" in
      socket:*) echo "S $pid $(echo "${tgt#socket:}" | tr -d '[]')" ;;


      /*) echo "F $pid $tgt" ;;
    esac
  done
done
echo E
`
