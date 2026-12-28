package telemetry

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"

	"semantic-firewall-proxy/internal/models"
)

type AsyncLogger struct {
	recordsChan chan models.TelemetryRecord
	file        *os.File
	writer      *bufio.Writer
	wg          sync.WaitGroup
	quit        chan struct{}
}

func NewAsyncLogger(filepath string, bufferSize int) (*AsyncLogger, error) {
	file, err := os.OpenFile(filepath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}

	al := &AsyncLogger{
		recordsChan: make(chan models.TelemetryRecord, bufferSize),
		file:        file,
		writer:      bufio.NewWriterSize(file, 64*1024),
		quit:        make(chan struct{}),
	}

	al.wg.Add(1)
	go al.worker()

	return al, nil
}

func (al *AsyncLogger) Push(record models.TelemetryRecord) {
	select {
	case al.recordsChan <- record:
	default:
		log.Println("[Telemetry] Warning: Buffer full, dropped record for request ID:", record.RequestID)
	}
}

func (al *AsyncLogger) worker() {
	defer al.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case record, ok := <-al.recordsChan:
			if !ok {

				_ = al.writer.Flush()
				return
			}
			al.writeRecord(record)

		case <-ticker.C:
			_ = al.writer.Flush()

		case <-al.quit:

			for len(al.recordsChan) > 0 {
				record := <-al.recordsChan
				al.writeRecord(record)
			}
			_ = al.writer.Flush()
			return
		}
	}
}

func (al *AsyncLogger) writeRecord(record models.TelemetryRecord) {
	bytes, err := json.Marshal(record)
	if err != nil {
		log.Printf("[Telemetry] Error marshaling record: %v\n", err)
		return
	}
	_, _ = al.writer.Write(bytes)
	_ = al.writer.WriteByte('\n')
}

func (al *AsyncLogger) Close() error {
	close(al.quit)
	al.wg.Wait()
	_ = al.writer.Flush()
	return al.file.Close()
}
