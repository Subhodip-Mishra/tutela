package snapshot

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func SnapshotRedisRDB(ctx context.Context, address, rdbPath, destination string) (string, error) {
	host, authArgs, err := redisConnection(address)
	if err != nil {
		return "", err
	}
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", host)
	if err != nil {
		return "", fmt.Errorf("connect to Redis: %w", err)
	}
	defer connection.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancel()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return "", fmt.Errorf("set Redis snapshot deadline: %w", err)
		}
	}
	reader := bufio.NewReader(connection)
	if len(authArgs) > 0 {
		if _, err := redisCommand(connection, reader, append([]string{"AUTH"}, authArgs...)...); err != nil {
			return "", fmt.Errorf("authenticate to Redis: %w", err)
		}
	}
	before, err := redisInteger(connection, reader, "LASTSAVE")
	if err != nil {
		return "", err
	}
	startedAt := time.Now().Unix()
	if _, err := redisCommand(connection, reader, "BGSAVE"); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "already in progress") {
		return "", fmt.Errorf("request Redis background save: %w", err)
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		current, err := redisInteger(connection, reader, "LASTSAVE")
		if err != nil {
			return "", err
		}
		if current > before || current >= startedAt {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
	return copyHashedFile(rdbPath, destination)
}

func redisConnection(address string) (string, []string, error) {
	if !strings.Contains(address, "://") {
		return address, nil, nil
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return "", nil, fmt.Errorf("parse Redis URL: %w", err)
	}
	if parsed.Scheme != "redis" && parsed.Scheme != "rediss" {
		return "", nil, fmt.Errorf("Redis URL must use redis scheme; TLS URLs require an external TLS terminator")
	}
	if parsed.Scheme == "rediss" {
		return "", nil, errors.New("rediss URLs are not supported by this snapshot adapter")
	}
	host := parsed.Host
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(parsed.Hostname(), "6379")
	}
	var auth []string
	if parsed.User != nil {
		if password, ok := parsed.User.Password(); ok {
			if parsed.User.Username() == "" {
				auth = []string{password}
			} else {
				auth = []string{parsed.User.Username(), password}
			}
		}
	}
	return host, auth, nil
}

func redisInteger(connection net.Conn, reader *bufio.Reader, command string) (int64, error) {
	value, err := redisCommand(connection, reader, command)
	if err != nil {
		return 0, fmt.Errorf("Redis %s: %w", command, err)
	}
	result, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid Redis %s response: %q", command, value)
	}
	return result, nil
}

func redisCommand(connection net.Conn, reader *bufio.Reader, args ...string) (string, error) {
	if _, err := fmt.Fprintf(connection, "*%d\r\n", len(args)); err != nil {
		return "", err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(connection, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return "", err
		}
	}
	prefix, err := reader.ReadByte()
	if err != nil {
		return "", err
	}
	value, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
	switch prefix {
	case '+', ':':
		return value, nil
	case '-':
		return "", errors.New(value)
	case '$':
		length, err := strconv.Atoi(value)
		if err != nil || length < 0 {
			return "", fmt.Errorf("invalid Redis bulk response length %q", value)
		}
		data := make([]byte, length+2)
		if _, err := io.ReadFull(reader, data); err != nil {
			return "", err
		}
		return string(data[:length]), nil
	default:
		return "", fmt.Errorf("unsupported Redis response prefix %q", prefix)
	}
}

func copyHashedFile(source, destination string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return "", fmt.Errorf("create snapshot directory: %w", err)
	}
	in, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("open snapshot source: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("create snapshot artifact: %w", err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hash), in)
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(destination)
		return "", fmt.Errorf("copy snapshot artifact: %w", copyErr)
	}
	if closeErr != nil {
		os.Remove(destination)
		return "", fmt.Errorf("close snapshot artifact: %w", closeErr)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
