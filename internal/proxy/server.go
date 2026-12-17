package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const maxProtocolMessage = 64 << 20

type BeforeDestructive func(context.Context) error

type QueryEvent struct {
	Query        string
	Destructive  bool
	CheckpointID string
	Blocked      bool
	Duration     time.Duration
}

type Server struct {
	ListenAddr    string
	TargetAddr    string
	Before        BeforeDestructive
	BeforeWithID  func(context.Context) (string, error)
	BeforeQuery   func(context.Context, string) (string, error)
	IsDestructive func(string) bool
	OnQuery       func(QueryEvent)
	OnListening   func() error
	OnError       func(error)
}

func (s Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.ListenAddr, err)
	}
	defer listener.Close()
	if s.OnListening != nil {
		if err := s.OnListening(); err != nil {
			return fmt.Errorf("write proxy startup banner: %w", err)
		}
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept proxy connection: %w", err)
		}
		go s.handle(ctx, conn)
	}
}

func (s Server) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	backend, err := net.DialTimeout("tcp", s.TargetAddr, 5*time.Second)
	if err != nil {
		if s.OnError != nil {
			s.OnError(fmt.Errorf("connect to PostgreSQL target: %w", err))
		}
		return
	}
	defer backend.Close()
	if err := s.forwardClient(ctx, client, backend); err != nil {
		if s.OnError != nil && ctx.Err() == nil {
			s.OnError(err)
		}
	}
}

func (s Server) forwardClient(ctx context.Context, client, backend net.Conn) error {
	startup, err := readStartup(client)
	if err != nil {
		return err
	}
	if len(startup) == 8 {
		request := binary.BigEndian.Uint32(startup[4:])
		if request == 80877103 || request == 80877104 {
			return errors.New("TLS and GSS encryption are not supported by the inspecting proxy; refusing to downgrade the connection")
		}
		if request == 80877102 {
			_, err := backend.Write(startup)
			return err
		}
	}
	if _, err := backend.Write(startup); err != nil {
		return err
	}
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.Close()
			_ = backend.Close()
		})
	}
	copyDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(client, backend)
		closeDoneErr := error(nil)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			closeDoneErr = err
		}
		closeBoth()
		copyDone <- closeDoneErr
	}()
	defer closeBoth()
	state := protocolState{statements: make(map[string]string), portals: make(map[string]string)}
	for {
		message, err := readFrontendMessage(client)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		query, readyToExecute := state.observe(message)
		if readyToExecute {
			start := time.Now()
			isDestructive := IsDestructiveSQL
			if s.IsDestructive != nil {
				isDestructive = s.IsDestructive
			}
			destructive := isDestructive(query)
			var checkpointID string
			if destructive && (s.BeforeQuery != nil || s.BeforeWithID != nil || s.Before != nil) {
				var err error
				if s.BeforeQuery != nil {
					checkpointID, err = s.BeforeQuery(ctx, query)
				} else if s.BeforeWithID != nil {
					checkpointID, err = s.BeforeWithID(ctx)
				} else {
					err = s.Before(ctx)
				}
				if err != nil {
					if s.OnQuery != nil {
						s.OnQuery(QueryEvent{
							Query:       query,
							Destructive: true,
							Blocked:     true,
							Duration:    time.Since(start),
						})
					}
					return fmt.Errorf("checkpoint before destructive SQL: %w", err)
				}
			}
			if _, err := backend.Write(message); err != nil {
				return err
			}
			if s.OnQuery != nil {
				s.OnQuery(QueryEvent{
					Query:        query,
					Destructive:  destructive,
					CheckpointID: checkpointID,
					Duration:     time.Since(start),
				})
			}
		} else if _, err := backend.Write(message); err != nil {
			return err
		}
		select {
		case err := <-copyDone:
			return err
		default:
		}
	}
}

func readStartup(reader io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("read PostgreSQL startup length: %w", err)
	}
	length := binary.BigEndian.Uint32(header)
	if length < 8 || length > maxProtocolMessage {
		return nil, fmt.Errorf("invalid PostgreSQL startup length %d", length)
	}
	message := make([]byte, length)
	copy(message, header)
	if _, err := io.ReadFull(reader, message[4:]); err != nil {
		return nil, fmt.Errorf("read PostgreSQL startup message: %w", err)
	}
	return message, nil
}

func readFrontendMessage(reader io.Reader) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length < 4 || length > maxProtocolMessage {
		return nil, fmt.Errorf("invalid PostgreSQL message length %d", length)
	}
	message := make([]byte, 1+length)
	copy(message, header)
	if _, err := io.ReadFull(reader, message[5:]); err != nil {
		return nil, err
	}
	return message, nil
}

type protocolState struct {
	statements map[string]string
	portals    map[string]string
}

func (s protocolState) observe(message []byte) (string, bool) {
	payload := message[5:]
	switch message[0] {
	case 'Q':
		return cString(payload), true
	case 'P':
		statement, offset, ok := readCString(payload, 0)
		if !ok {
			return "", false
		}
		query, _, ok := readCString(payload, offset)
		if ok {
			s.statements[statement] = query
		}
	case 'B':
		portal, offset, ok := readCString(payload, 0)
		if !ok {
			return "", false
		}
		statement, _, ok := readCString(payload, offset)
		if ok {
			s.portals[portal] = statement
		}
	case 'E':
		portal, _, ok := readCString(payload, 0)
		if !ok {
			return "", false
		}
		return s.statements[s.portals[portal]], true
	case 'C':
		if len(payload) == 0 {
			return "", false
		}
		name, _, ok := readCString(payload, 1)
		if !ok {
			return "", false
		}
		if payload[0] == 'S' {
			delete(s.statements, name)
		} else if payload[0] == 'P' {
			delete(s.portals, name)
		}
	}
	return "", false
}

func cString(payload []byte) string {
	value, _, ok := readCString(payload, 0)
	if !ok {
		return ""
	}
	return value
}

func readCString(payload []byte, offset int) (string, int, bool) {
	if offset < 0 || offset >= len(payload) {
		return "", 0, false
	}
	for i, b := range payload {
		if i >= offset && b == 0 {
			return string(payload[offset:i]), i + 1, true
		}
	}
	return "", 0, false
}
