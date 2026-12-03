package mount

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"alinas-go/internal/consts"
	"alinas-go/internal/tls"
)

type StateFile struct {
	PID                     int      `json:"pid"`
	Cmd                     []string `json:"cmd"`
	ConfigFile              string   `json:"config_file"`
	Files                   []string `json:"files"`
	LocalDNS                string   `json:"local_dns"`
	LocalIP                 string   `json:"local_ip"`
	NASDNS                  string   `json:"nas_dns"`
	NASIP                   string   `json:"nas_ip"`
	Mountpoint              string   `json:"mountpoint"`
	Timeo                   int      `json:"timeo"`
	BindTag                 string   `json:"bindtag"`
	AccessPoint             string   `json:"accessPoint,omitempty"`
	MountStateDir           string   `json:"mountStateDir,omitempty"`
	CommonName              string   `json:"commonName,omitempty"`
	Region                  string   `json:"region,omitempty"`
	CertificateCreationTime string   `json:"certificateCreationTime,omitempty"`
	Certificate             string   `json:"certificate,omitempty"`
	PrivateKey              string   `json:"privateKey,omitempty"`
	FSID                    string   `json:"fsId,omitempty"`
	CredentialsMethod       string   `json:"credentialsMethod,omitempty"`
	UUID                    string   `json:"uuid,omitempty"`
	Sign                    string   `json:"sign,omitempty"`
}

type loadedState struct {
	PID           int      `json:"pid"`
	Cmd           []string `json:"cmd"`
	Files         []string `json:"files"`
	LocalDNS      string   `json:"local_dns"`
	LocalIP       string   `json:"local_ip"`
	NASDNS        string   `json:"nas_dns"`
	Mountpoint    string   `json:"mountpoint"`
	MountStateDir string   `json:"mountStateDir"`
}

func pyStr(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'g', -1, 64)
	case bool:
		if val {
			return "True"
		}
		return "False"
	case nil:
		return "None"
	}
	return fmt.Sprintf("%v", v)
}

func SignState(state map[string]interface{}) string {
	keys := make([]string, 0, len(state))
	for k := range state {
		if k == consts.StateSign {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sum := md5.New()
	for _, k := range keys {
		val := state[k]
		switch v := val.(type) {
		case []string:
			for _, item := range v {
				sum.Write([]byte(pyStr(item)))
			}
		case []interface{}:
			for _, item := range v {
				sum.Write([]byte(pyStr(item)))
			}
		default:
			sum.Write([]byte(pyStr(val)))
		}
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func WriteStateFile(localDNS string, ctx *MountContext, tunnelPID int, command []string, configFile string, files []string, stateFileDir string, certDetails *tls.CertDetails, uuid string) (string, error) {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}
	stateFile := "~" + localDNS
	bindTag := ctx.Options["bindtag"]

	absMountpoint, err := filepath.Abs(ctx.Mountpoint)
	if err != nil {
		absMountpoint = ctx.Mountpoint
	}

	state := map[string]interface{}{
		"pid":         tunnelPID,
		"cmd":         command,
		"config_file": configFile,
		"files":       files,
		"local_dns":   localDNS,
		"local_ip":    ctx.Options["proxy"],
		"nas_dns":     ctx.DNS,
		"nas_ip":      ctx.Options["nas_ip"],
		"mountpoint":  absMountpoint,
		"timeo":       GetAlitimeout(ctx.Options),
		"bindtag":     bindTag,
	}
	if certDetails != nil {
		state["accessPoint"] = certDetails.AccessPoint
		state["mountStateDir"] = certDetails.MountStateDir
		state["commonName"] = certDetails.CommonName
		state["region"] = certDetails.Region
		state["certificateCreationTime"] = certDetails.CertificateCreationTime
		state["certificate"] = certDetails.Certificate
		state["privateKey"] = certDetails.PrivateKey
		state["fsId"] = certDetails.FSID
		state["credentialsMethod"] = certDetails.CredentialsMethod
	}
	if uuid != "" {
		state["uuid"] = uuid
	}
	state[consts.StateSign] = SignState(state)

	b, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(stateFileDir, stateFile), b, 0o644); err != nil {
		return "", err
	}
	return stateFile, nil
}

func LoadStateFile(stateFileDir, stateFile string) (*loadedState, error) {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}
	p := filepath.Join(stateFileDir, stateFile)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var s loadedState
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func findStateFileByMountpoint(stateFileDir, mountpoint string) (string, *loadedState, error) {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}
	abs, err := filepath.Abs(mountpoint)
	if err != nil {
		abs = mountpoint
	}
	entries, err := os.ReadDir(stateFileDir)
	if err != nil {
		return "", nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "~") {
			continue
		}
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		if strings.HasSuffix(name, "+") {
			continue
		}
		if strings.HasPrefix(name, "stunnel-config.") {
			continue
		}
		if strings.HasPrefix(name, "bindroot-") {
			continue
		}
		s, err := LoadStateFile(stateFileDir, name)
		if err != nil {
			continue
		}
		if s.Mountpoint == abs || s.Mountpoint == mountpoint {
			return name, s, nil
		}
	}
	return "", nil, os.ErrNotExist
}
