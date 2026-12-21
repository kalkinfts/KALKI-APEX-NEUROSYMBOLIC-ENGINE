package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type result struct { latency time.Duration; status int; err error }

func main() {
	target:=flag.String("url","http://127.0.0.1:8080/v1/events","ingress URL")
	secret:=flag.String("secret","","HMAC secret")
	tenant:=flag.String("tenant","11111111-1111-4111-8111-111111111111","provisioned tenant UUID")
	requests:=flag.Int("requests",10000,"total requests")
	concurrency:=flag.Int("concurrency",32,"parallel workers")
	bodyBytes:=flag.Int("body-bytes",128,"approximate JSON body size")
	timeout:=flag.Duration("timeout",10*time.Second,"per-request timeout")
	flag.Parse()
	if *secret=="" || *requests<1 || *concurrency<1 || *bodyBytes<16 { panic("secret, positive requests/concurrency, and body-bytes >=16 are required") }
	if len(*tenant)!=36 { panic("tenant must be a provisioned UUID") }
	padding:=bytes.Repeat([]byte("x"),*bodyBytes)
	body,_:=json.Marshal(map[string]string{"padding":string(padding)})
	client:=&http.Client{Timeout:*timeout}
	runID:=strconv.FormatInt(time.Now().UnixNano(),10)
	jobs:=make(chan int)
	results:=make(chan result,*requests)
	var accepted atomic.Int64
	var wg sync.WaitGroup
	start:=time.Now()
	for w:=0;w<*concurrency;w++ {
		wg.Add(1)
		go func(){ defer wg.Done(); for i:=range jobs {
			ts:=strconv.FormatInt(time.Now().Unix(),10)
			key:=fmt.Sprintf("bench-%s-%d",runID,i)
			mac:=hmac.New(sha256.New,[]byte(*secret))
			mac.Write([]byte(ts+"."+*tenant+"."+key+"."))
			mac.Write(body)
			req,err:=http.NewRequestWithContext(context.Background(),http.MethodPost,*target,bytes.NewReader(body))
			if err!=nil { results<-result{err:err}; continue }
			req.Header.Set("Content-Type","application/json")
			req.Header.Set("X-Kalki-Tenant",*tenant)
			req.Header.Set("Idempotency-Key",key)
			req.Header.Set("X-Kalki-Timestamp",ts)
			req.Header.Set("X-Kalki-Signature",hex.EncodeToString(mac.Sum(nil)))
			t0:=time.Now()
			resp,err:=client.Do(req)
			r:=result{latency:time.Since(t0),err:err}
			if err==nil { r.status=resp.StatusCode; resp.Body.Close(); if r.status==http.StatusAccepted { accepted.Add(1) } }
			results<-r
		} }()
	}
	go func(){ for i:=0;i<*requests;i++ { jobs<-i }; close(jobs); wg.Wait(); close(results) }()
	var samples []time.Duration
	var failures int
	for r:=range results { if r.err!=nil || r.status!=http.StatusAccepted { failures++ }; samples=append(samples,r.latency) }
	elapsed:=time.Since(start)
	sort.Slice(samples,func(i,j int)bool{return samples[i]<samples[j]})
	percentile:=func(p float64) time.Duration { if len(samples)==0{return 0}; idx:=int(float64(len(samples)-1)*p); return samples[idx] }
	fmt.Printf("requests=%d accepted=%d failed=%d elapsed=%s throughput_rps=%.2f p50=%s p95=%s p99=%s\n",len(samples),accepted.Load(),failures,elapsed,float64(len(samples))/elapsed.Seconds(),percentile(.50),percentile(.95),percentile(.99))
	if failures>0 { panic("benchmark observed failed requests") }
}
