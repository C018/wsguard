package main

import (
	"bytes"
	"os"
)

// logLines is how many lines of the log are kept.
const logLines = 1000

// logFile is a log that keeps only its newest lines. It is cut to max lines when it
// has a tenth more, so that not every line makes it write the file anew.
type logFile struct {
	name  string
	max   int
	f     *os.File
	lines int
}

func openLog(name string, max int) (*logFile, error) {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	os.Remove(name + ".1") // older versions moved a full log there
	l := &logFile{name: name, max: max, f: f}
	l.trim()
	return l, nil
}

// Write is called by package log, one call at a time.
func (l *logFile) Write(p []byte) (int, error) {
	n, err := l.f.Write(p)
	l.lines += bytes.Count(p[:n], []byte("\n"))
	if l.lines > l.max+l.max/10 {
		l.trim()
	}
	return n, err
}

// trim removes the oldest lines. If it cannot, the file grows on until the next time.
func (l *logFile) trim() {
	b, _ := os.ReadFile(l.name)
	l.lines = bytes.Count(b, []byte("\n"))
	if l.lines <= l.max {
		return
	}
	for ; l.lines > l.max; l.lines-- {
		_, b, _ = bytes.Cut(b, []byte("\n"))
	}
	os.WriteFile(l.name, b, 0o600) // l.f goes on at the new end
}
