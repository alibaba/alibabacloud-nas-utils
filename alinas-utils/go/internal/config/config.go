package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"alinas-go/internal/consts"
)

type SafeConfig struct {
	cfg            *iniConfig
	ConfigFile     string
	ConfigFileErr  bool
}

func (c *SafeConfig) Get(section, key, def string) string {
	if c == nil || c.cfg == nil {
		return def
	}
	if v, ok := c.cfg.get(section, key); ok {
		return v
	}
	return def
}

func (c *SafeConfig) GetInt(section, key string, def, minv, maxv int) int {
	if c == nil || c.cfg == nil {
		return def
	}
	v, ok := c.cfg.get(section, key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	if n < minv {
		return minv
	}
	if n > maxv {
		return maxv
	}
	return n
}

func (c *SafeConfig) GetBool(section, key string, def bool) bool {
	if c == nil || c.cfg == nil {
		return def
	}
	v, ok := c.cfg.get(section, key)
	if !ok {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "1", "on":
		return true
	case "false", "no", "0", "off":
		return false
	}
	return def
}

func (c *SafeConfig) HasOption(section, key string) bool {
	if c == nil || c.cfg == nil {
		return false
	}
	_, ok := c.cfg.get(section, key)
	return ok
}

func ReadConfig(configFile string) (*SafeConfig, error) {
	if configFile == "" {
		configFile = consts.ConfigFile
	}
	p := newINIConfig()
	filesLoaded, err := p.readFile(configFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	cfg := &SafeConfig{
		cfg:           p,
		ConfigFile:    configFile,
		ConfigFileErr: !filesLoaded,
	}
	if !filesLoaded {
		fmt.Fprintf(os.Stderr, "Config file %s is not found, please be attention\n", configFile)
	}
	return cfg, nil
}

type iniConfig struct {
	mu       sync.Mutex
	sections map[string]map[string]string
}

func newINIConfig() *iniConfig {
	return &iniConfig{sections: map[string]map[string]string{}}
}

func (p *iniConfig) get(section, key string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sections[section]
	if !ok {
		return "", false
	}
	v, ok := s[key]
	return v, ok
}

func (p *iniConfig) readFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()

	p.mu.Lock()
	defer p.mu.Unlock()

	current := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = line[1 : len(line)-1]
			if _, ok := p.sections[current]; !ok {
				p.sections[current] = map[string]string{}
			}
			continue
		}
		k, v := line, ""
		if idx := strings.IndexByte(line, '='); idx >= 0 {
			k = strings.TrimSpace(line[:idx])
			v = strings.TrimSpace(line[idx+1:])
		}
		if current == "" {
			continue
		}
		if _, ok := p.sections[current]; !ok {
			p.sections[current] = map[string]string{}
		}
		p.sections[current][k] = v
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	return true, nil
}

type rotatingWriter struct {
	mu         sync.Mutex
	dir        string
	filename   string
	maxBytes   int64
	backupCount int
	file       *os.File
}

func newRotatingWriter(dir, filename string, maxBytes int64, backupCount int) (*rotatingWriter, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	w := &rotatingWriter{
		dir:         dir,
		filename:    filename,
		maxBytes:    maxBytes,
		backupCount: backupCount,
	}
	if err := w.openFile(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) openFile() error {
	f, err := os.OpenFile(filepath.Join(w.dir, w.filename), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	w.file = f
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.openFile(); err != nil {
			return 0, err
		}
	}
	stat, err := w.file.Stat()
	if err == nil && stat.Size()+int64(len(p)) > w.maxBytes {
		if rerr := w.rotate(); rerr != nil {
			return 0, rerr
		}
	}
	n, err := w.file.Write(p)
	if err != nil {
		w.file.Close()
		w.file = nil
		return n, err
	}
	return n, nil
}

func (w *rotatingWriter) rotate() error {
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
	base := filepath.Join(w.dir, w.filename)
	for i := w.backupCount; i > 0; i-- {
		src := base
		if i > 1 {
			src = fmt.Sprintf("%s.%d", base, i-1)
		}
		dst := fmt.Sprintf("%s.%d", base, i)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	if _, err := os.Stat(base); err == nil {
		_ = os.Rename(base, base+".1")
	}
	return w.openFile()
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
	return nil
}

type logLevel int

const (
	levelInvalid logLevel = iota
	levelDebug
	levelInfo
	levelWarning
	levelError
	levelCritical
)

func parseLogLevel(s string) logLevel {
	switch s {
	case "debug":
		return levelDebug
	case "info":
		return levelInfo
	case "warning":
		return levelWarning
	case "error":
		return levelError
	case "critical":
		return levelCritical
	}
	return levelInvalid
}

type levelLogger struct {
	*log.Logger
	level logLevel
}

func newLevelLogger(w io.Writer, level logLevel, debugShortFile bool) *levelLogger {
	flags := log.LstdFlags
	if level <= levelDebug && debugShortFile {
		flags |= log.Lshortfile
	}
	return &levelLogger{
		Logger: log.New(w, "", flags),
		level:  level,
	}
}

func (l *levelLogger) Debugf(format string, v ...interface{}) {
	if l == nil || l.level > levelDebug {
		return
	}
	if err := l.Logger.Output(2, fmt.Sprintf(format, v...)); err != nil {
		_ = err
	}
}

func (l *levelLogger) Infof(format string, v ...interface{}) {
	if l == nil || l.level > levelInfo {
		return
	}
	_ = l.Logger.Output(2, fmt.Sprintf(format, v...))
}

func (l *levelLogger) Warningf(format string, v ...interface{}) {
	if l == nil || l.level > levelWarning {
		return
	}
	_ = l.Logger.Output(2, fmt.Sprintf(format, v...))
}

func (l *levelLogger) Errorf(format string, v ...interface{}) {
	if l == nil || l.level > levelError {
		return
	}
	_ = l.Logger.Output(2, fmt.Sprintf(format, v...))
}

func (l *levelLogger) Criticalf(format string, v ...interface{}) {
	if l == nil {
		return
	}
	_ = l.Logger.Output(2, fmt.Sprintf(format, v...))
}

var levelLog *levelLogger

func BootstrapLogging(cfg *SafeConfig, logDir string) error {
	if logDir == "" {
		logDir = consts.LogDir
	}
	logType := cfg.Get(consts.ConfigSection, "logging_type", "file")
	rawLevel := strings.ToLower(cfg.Get(consts.ConfigSection, "logging_level", "info"))

	var w io.Writer
	switch logType {
	case "file":
		maxBytes := cfg.GetInt(consts.ConfigSection, "logging_max_bytes", 1048576, 1048576, 1048576*16)
		fileCount := cfg.GetInt(consts.ConfigSection, "logging_file_count", 8, 1, 16)
		rw, err := newRotatingWriter(logDir, consts.LogFile, int64(maxBytes), fileCount)
		if err != nil {
			return err
		}
		w = rw
	default:
		w = os.Stderr
	}

	level := parseLogLevel(rawLevel)
	levelErr := false
	if level == levelInvalid {
		level = levelInfo
		levelErr = true
	}

	levelLog = newLevelLogger(w, level, true)

	if levelErr {
		levelLog.Errorf("Malformed logging level %q, setting logging level to info", rawLevel)
	}
	if cfg.ConfigFileErr {
		levelLog.Errorf("Config file %s is not found, please check", cfg.ConfigFile)
	}
	return nil
}

func Log() *levelLogger {
	if levelLog == nil {
		levelLog = newLevelLogger(os.Stderr, levelInfo, false)
	}
	return levelLog
}

var ErrConfigMissing = errors.New("config file is missing")
