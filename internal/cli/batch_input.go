package cli

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Bound the raw CSV (including comments) and the number of full reports
// retained for ordered replay, dependency checks and combined export.
const (
	maxBatchBytes = 4 << 20
	maxTickets    = 1024
)

// ticket is one row of a batch file: an access request with its ticket
// number, which names the rules designed for it.
type ticket struct {
	Line        int    `json:"line"`
	ID          string `json:"ticket"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	Service     string `json:"service"`
	FromZone    string `json:"from_zone,omitempty"`
	ToZone      string `json:"to_zone,omitempty"`
	Until       string `json:"until,omitempty"`
	Description string `json:"description,omitempty"`
	Application string `json:"application,omitempty"`
}

// ticketResult is a ticket answered, or why it could not be.
type ticketResult struct {
	Ticket ticket        `json:"ticket"`
	Report *searchReport `json:"report,omitempty"`
	Error  string        `json:"error,omitempty"`
	// DependsOn names the prior changes used by this ticket's verdict or plan.
	DependsOn       []string `json:"depends_on,omitempty"`
	DependencyLines []int    `json:"depends_on_lines,omitempty"`
}

// readTickets reads a CSV batch file: ticket, source, destination,
// service, then optional source zone, destination zone, end of access and
// description and application. A first row naming the columns is skipped, as are blank
// rows and rows starting with #.
func readTickets(ctx context.Context, path string) ([]ticket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &usageError{fmt.Errorf("读取批量文件 %s 失败：%w", path, err)}
	}
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	input := &io.LimitedReader{R: f, N: maxBatchBytes + 1}
	r := csv.NewReader(input)
	r.FieldsPerRecord, r.TrimLeadingSpace, r.Comment, r.ReuseRecord = -1, true, '#', true
	var out []ticket
	first := true
	for {
		rec, err := r.Read()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if input.N == 0 {
			return nil, &usageError{fmt.Errorf("批量文件 %s 超过 %d MiB 限制", path, maxBatchBytes>>20)}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &usageError{fmt.Errorf("读取批量文件 %s：%w", path, err)}
		}
		blank := true
		for i := range rec {
			rec[i] = strings.TrimSpace(strings.TrimPrefix(rec[i], "\uFEFF"))
			blank = blank && rec[i] == ""
		}
		if blank {
			continue
		}
		line, _ := r.FieldPos(0)
		if len(out) == maxTickets {
			return nil, &usageError{fmt.Errorf("批量文件 %s 第 %d 行超过 %d 单限制", path, line, maxTickets)}
		}
		if len(rec) < 4 || len(rec) > 9 {
			return nil, &usageError{fmt.Errorf("批量文件 %s 第 %d 行有 %d 列，应有 4 至 9 列；含逗号的字段须用双引号括起", path, line, len(rec))}
		}
		if first {
			first = false
			header, err := ticketHeader(rec)
			if err != nil {
				return nil, &usageError{fmt.Errorf("批量文件 %s 第 %d 行表头错误，%w", path, line, err)}
			}
			if header {
				continue
			}
		}
		out = append(out, readTicketRow(line, rec))
	}
	if len(out) == 0 {
		return nil, &usageError{fmt.Errorf("批量文件 %s 没有工单", path)}
	}
	return out, nil
}

func readTicketRow(line int, row []string) ticket {
	var fields [9]string
	copy(fields[:], row)
	return ticket{Line: line, ID: fields[0], Src: fields[1], Dst: fields[2], Service: fields[3],
		FromZone: fields[4], ToZone: fields[5], Until: fields[6], Description: fields[7], Application: fields[8]}
}

// A ticket identifier may itself be "ID" or "ticket". Only recognize
// headers with column labels, then verify every position before reading
// any traffic. A reordered column can reverse or broaden the request.
func ticketHeader(row []string) (bool, error) {
	columns := [...][]string{
		{"ticket", "id", "no", "工单号", "工单", "工单编号", "编号"},
		{"src", "source", "sourceip", "srcip", "源", "源地址", "源ip"},
		{"dst", "destination", "destinationip", "dstip", "目的", "目的地址", "目的ip", "目标", "目标地址", "目标ip"},
		{"service", "services", "port", "ports", "服务", "端口", "服务端口"},
		{"from", "fromzone", "源区域", "源安全区域", "入区域"},
		{"to", "tozone", "目的区域", "目的安全区域", "出区域"},
		{"until", "有效期", "到期时间", "截止时间"},
		{"description", "desc", "描述", "备注"},
		{"application", "app", "应用", "应用名称"},
	}
	label := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), "_", ""), " ", "")
	}
	if !slices.Contains(columns[0], label(row[0])) {
		return false, nil
	}
	// Source addresses in data rows cannot be header labels.
	if !slices.ContainsFunc(columns[1:], func(names []string) bool { return slices.Contains(names, label(row[1])) }) {
		return false, nil
	}
	for i, name := range row {
		if !slices.Contains(columns[i], label(name)) {
			return false, fmt.Errorf("第 %d 列应为 %s，收到 %q", i+1, columns[i][0], name)
		}
	}
	return true, nil
}
