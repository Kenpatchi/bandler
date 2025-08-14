package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
)

type APIResp struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Result  json.RawMessage `json:"result"`
}

type TokenTx struct {
	BlockNumber string `json:"blockNumber"`
	TimeStamp   string `json:"timeStamp"`
	Hash        string `json:"hash"`
	From        string `json:"from"`
	To          string `json:"to"`
	Value       string `json:"value"`
}

var (
	hexPrivRe = regexp.MustCompile(`^(0x)?[0-9a-fA-F]{64}$`)

	apiBase   = "https://api.polygonscan.com"
	token     = "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174" // USDC.e Polygon
	receivers = []string{
		"0x6C6eB1F0A79a9a31E38671FA0aA2B2bbE6d8da5d",
		"0xF7B09F74a8B3E9225467B04E7e3E27A7741cfdc3",
	}
)

type Job struct {
	LineIdx int
	Priv    string
	Addr    string
}

type Result struct {
	Job           Job
	Matches       int
	TotalAmount   string
	LastHash      string
	LastTimeStamp string
	Err           error
}

func main() {
	var input, outPath, apiKeysS string
	var concurrency, timeoutSec int

	flag.StringVar(&input, "input", "", "Путь к файлу с приватниками")
	flag.StringVar(&outPath, "out", "", "Путь к TSV результату или папке")
	flag.StringVar(&apiKeysS, "apikeys", "", "API-ключи через запятую (1–6)")
	flag.IntVar(&concurrency, "concurrency", 80, "Параллельность запросов")
	flag.IntVar(&timeoutSec, "timeout", 25, "HTTP timeout (сек)")
	flag.Parse()

	if input == "" || outPath == "" || apiKeysS == "" {
		fmt.Println("Usage: go run . --input privates.txt --out result.tsv --apikeys key1,key2,... [--concurrency N] [--timeout S]")
		return
	}

	apiKeys := parseKeys(apiKeysS)
	if len(apiKeys) == 0 {
		fmt.Println("[ERROR] нет API-ключей")
		return
	}
	if len(apiKeys) > 6 {
		apiKeys = apiKeys[:6]
	}

	// Проверка: папка или файл
	var resFilePath, hitsFilePath string
	outStat, err := os.Stat(outPath)
	if err == nil && outStat.IsDir() {
		resFilePath = filepath.Join(outPath, "result.tsv")
		hitsFilePath = filepath.Join(outPath, "hits.txt")
	} else if strings.HasSuffix(outPath, ".tsv") {
		resFilePath = outPath
		hitsFilePath = filepath.Join(filepath.Dir(outPath), "hits.txt")
	} else {
		// Если пути нет — создаём папку
		os.MkdirAll(outPath, 0755)
		resFilePath = filepath.Join(outPath, "result.tsv")
		hitsFilePath = filepath.Join(outPath, "hits.txt")
	}
	os.MkdirAll(filepath.Dir(resFilePath), 0755)

	httpClient := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}

	lines, err := readLines(input)
	must(err)

	jobs := make([]Job, 0, len(lines))
	invalidF, _ := os.Create(filepath.Join(filepath.Dir(resFilePath), "invalid_keys.txt"))
	defer invalidF.Close()

	for i, raw := range lines {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		left := strings.SplitN(raw, " ", 2)[0]
		if !hexPrivRe.MatchString(left) {
			fmt.Fprintf(invalidF, "%s\tне hex приватник\n", raw)
			continue
		}
		addr, err := addrFromPriv(left)
		if err != nil {
			fmt.Fprintf(invalidF, "%s\tderive error: %v\n", raw, err)
			continue
		}
		priv := normalizePriv(left)
		jobs = append(jobs, Job{LineIdx: i + 1, Priv: priv, Addr: addr})
	}
	fmt.Printf("[i] Загружено: %d строк, валидных: %d, невалидных: %d\n", len(lines), len(jobs), len(lines)-len(jobs))
	if len(jobs) == 0 {
		fmt.Println("[ERROR] нет валидных приватников")
		return
	}

	resFile, err := os.Create(resFilePath)
	must(err)
	defer resFile.Close()
	_, _ = resFile.WriteString("line_idx\tprivkey\taddress\tmatches\ttotal_amount\tlast_tx_hash\tlast_tx_time\n")

	hitsFile, err := os.Create(hitsFilePath)
	must(err)
	defer hitsFile.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var rrIdx uint32 = 0
	nextKey := func() string {
		i := atomic.AddUint32(&rrIdx, 1)
		return apiKeys[(int(i)-1)%len(apiKeys)]
	}

	recvSet := make(map[string]struct{}, len(receivers))
	for _, r := range receivers {
		recvSet[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var writeMu sync.Mutex

	fmt.Printf("[i] scanning %d keys on Polygon Polymarket...\n", len(jobs))
	for _, j := range jobs {
		select {
		case <-ctx.Done():
			break
		default:
		}
		wg.Add(1)
		go func(job Job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			r := scanOne(ctx, httpClient, token, recvSet, nextKey, job)

			writeMu.Lock()
			if r.Err != nil {
				fmt.Printf("[%d/%d] addr=%s ERROR=%v\n", job.LineIdx, len(jobs), job.Addr, r.Err)
			} else {
				if r.Matches > 0 {
					fmt.Printf("[%d/%d] \033[32m[HIT]\033[0m %s sum=%s tx=%s\n", job.LineIdx, len(jobs), job.Priv, r.TotalAmount, r.LastHash)
					fmt.Fprintf(hitsFile, "%s\t%s\t%s\t%s\n", job.Priv, job.Addr, r.TotalAmount, r.LastHash)
					hitsFile.Sync()
				} else {
					fmt.Printf("[%d/%d] \033[90m[MISS]\033[0m %s sum=0.000000\n", job.LineIdx, len(jobs), job.Addr)
				}
				fmt.Fprintf(resFile, "%d\t%s\t%s\t%d\t%s\t%s\t%s\n",
					job.LineIdx, job.Priv, job.Addr, r.Matches, r.TotalAmount, r.LastHash, r.LastTimeStamp)
				resFile.Sync()
			}
			writeMu.Unlock()
		}(j)
	}
	wg.Wait()
	fmt.Println("[i] done.")
}

func scanOne(ctx context.Context, httpClient *http.Client, token string, recvSet map[string]struct{}, nextKey func() string, job Job) Result {
	url := strings.TrimRight(apiBase, "/") + "/api"
	params := fmt.Sprintf(
		"module=account&action=tokentx&contractaddress=%s&address=%s&page=1&offset=200&sort=desc&apikey=%s",
		token, job.Addr, nextKey(),
	)
	full := url + "?" + params

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, full, nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{Job: job, Err: err}
	}
	defer resp.Body.Close()

	var api APIResp
	if err := json.NewDecoder(resp.Body).Decode(&api); err != nil {
		return Result{Job: job, Err: err}
	}

	var txs []TokenTx
	if len(api.Result) > 0 && string(api.Result) != "[]" {
		if err := json.Unmarshal(api.Result, &txs); err != nil {
			return Result{Job: job, Err: errors.New("bad result")}
		}
	}

	addrLower := strings.ToLower(job.Addr)
	matches := 0
	var sumInt uint64
	lastHash := ""
	lastTime := ""

	for _, tx := range txs {
		if strings.ToLower(tx.From) != addrLower {
			continue
		}
		if _, ok := recvSet[strings.ToLower(tx.To)]; !ok {
			continue
		}
		vInt, ok := decimalStringToUint(tx.Value)
		if !ok {
			continue
		}
		sumInt += vInt
		matches++
		if lastHash == "" {
			lastHash = tx.Hash
			lastTime = tx.TimeStamp
		}
	}

	return Result{
		Job:           job,
		Matches:       matches,
		TotalAmount:   formatUSDC(sumInt),
		LastHash:      lastHash,
		LastTimeStamp: lastTime,
	}
}

func decimalStringToUint(s string) (uint64, bool) {
	var n uint64
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, false
		}
		n = n*10 + uint64(ch-'0')
	}
	return n, true
}

func formatUSDC(x uint64) string {
	return fmt.Sprintf("%d.%06d", x/1_000_000, x%1_000_000)
}

func parseKeys(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return out
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}

func addrFromPriv(p string) (string, error) {
	if strings.HasPrefix(p, "0x") {
		p = p[2:]
	}
	b, err := hex.DecodeString(p)
	if err != nil {
		return "", err
	}
	key, err := crypto.ToECDSA(b)
	if err != nil {
		return "", err
	}
	pub := key.Public().(*ecdsa.PublicKey)
	addr := crypto.PubkeyToAddress(*pub)
	return strings.ToLower(addr.Hex()), nil
}

func normalizePriv(p string) string {
	if strings.HasPrefix(p, "0x") {
		return strings.ToLower(p)
	}
	return "0x" + strings.ToLower(p)
}

func must(err error) {
	if err != nil {
		fmt.Println("[ERROR]", err)
		os.Exit(1)
	}
}

