// potgw — passerelle locale PoT v7 vers Hyperledger Fabric (Fabric Gateway, gRPC permanent).
//
// Remplace l'appel à la CLI `peer` (un processus lancé par appel, ~0,5 s de démarrage
// et une connexion TLS neuve à chaque fois) par deux connexions gRPC gardées ouvertes :
//   - org1 : peer0.org1 (identité Org1 admin) — evaluate et submit ;
//   - org2 : peer0.org2 (identité Org2 admin) — evaluate seulement (seconde lecture
//     indépendante de ProposeChallenge, comme le faisait l'Oracle avec deux `peer query`).
// Le submit exige l'endossement des deux organisations (politique AND du chaincode).
//
// API HTTP JSON sur 127.0.0.1 uniquement (POTGW_ADDR, défaut 127.0.0.1:7071) :
//   POST /evaluate {"org":"org1|org2","fn":"...","args":["..."]}
//        -> {"ok":true,"result":"...","ms":1.2}  |  {"ok":false,"err":"...","ms":...}
//   POST /submit   {"fn":"...","args":["..."],"timeout_s":15}
//        -> {"ok":true,"txid":"...","ms":...,"t_endorse_ms":...,"t_commit_ms":...}
//   GET  /health   -> {"ok":true}
//
// Configuration par variables d'environnement (CHEMINS, aucun secret dans le code) :
//   ORG1_ADMIN_MSP, ORG2_ADMIN_MSP   dossiers msp des admins (signcerts/, keystore/)
//   PEER0_ORG1_CA, PEER0_ORG2_CA     certificats TLS des pairs
//   POTGW_ORG1_PEER (localhost:7051), POTGW_ORG2_PEER (localhost:9051)
//   POTGW_CHANNEL (potchannel), POTGW_CC (potcc)
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/hash"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type orgConn struct {
	name     string
	gw       *client.Gateway
	contract *client.Contract
	grpcConn *grpc.ClientConn
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("variable %s manquante (sourcer fabric_env.sh)", k)
	}
	return v
}

func firstFile(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if !e.IsDir() {
			return filepath.Join(dir, e.Name()), nil
		}
	}
	return "", fmt.Errorf("aucun fichier dans %s", dir)
}

func connectOrg(name, mspID, peerAddr, host, tlsCA, mspDir, channel, cc string) (*orgConn, error) {
	caPEM, err := os.ReadFile(tlsCA)
	if err != nil {
		return nil, fmt.Errorf("%s: CA TLS: %w", name, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s: CA TLS illisible", name)
	}
	conn, err := grpc.NewClient(peerAddr,
		grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(pool, host)))
	if err != nil {
		return nil, fmt.Errorf("%s: gRPC: %w", name, err)
	}
	certPath, err := firstFile(filepath.Join(mspDir, "signcerts"))
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	cert, err := identity.CertificateFromPEM(certPEM)
	if err != nil {
		return nil, err
	}
	id, err := identity.NewX509Identity(mspID, cert)
	if err != nil {
		return nil, err
	}
	keyPath, err := firstFile(filepath.Join(mspDir, "keystore"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	pk, err := identity.PrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	sign, err := identity.NewPrivateKeySign(pk)
	if err != nil {
		return nil, err
	}
	gw, err := client.Connect(id, client.WithSign(sign), client.WithHash(hash.SHA256),
		client.WithClientConnection(conn),
		client.WithEvaluateTimeout(10*time.Second),
		client.WithEndorseTimeout(15*time.Second),
		client.WithSubmitTimeout(10*time.Second),
		client.WithCommitStatusTimeout(60*time.Second))
	if err != nil {
		return nil, err
	}
	return &orgConn{name: name, gw: gw, grpcConn: conn,
		contract: gw.GetNetwork(channel).GetContract(cc)}, nil
}

// errText garde le message utile (ex. DECISION_MISMATCH renvoyé par le chaincode).
func errText(err error) string {
	var parts []string
	parts = append(parts, err.Error())
	if st, ok := status.FromError(err); ok {
		for _, d := range st.Details() {
			parts = append(parts, fmt.Sprintf("%v", d))
		}
	}
	s := strings.Join(parts, " | ")
	if len(s) > 600 {
		s = s[:600]
	}
	return s
}

func ms(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	channel := env("POTGW_CHANNEL", "potchannel")
	cc := env("POTGW_CC", "potcc")
	o1, err := connectOrg("org1", "Org1MSP", env("POTGW_ORG1_PEER", "localhost:7051"),
		"peer0.org1.example.com", mustEnv("PEER0_ORG1_CA"), mustEnv("ORG1_ADMIN_MSP"), channel, cc)
	if err != nil {
		log.Fatal(err)
	}
	o2, err := connectOrg("org2", "Org2MSP", env("POTGW_ORG2_PEER", "localhost:9051"),
		"peer0.org2.example.com", mustEnv("PEER0_ORG2_CA"), mustEnv("ORG2_ADMIN_MSP"), channel, cc)
	if err != nil {
		log.Fatal(err)
	}
	orgs := map[string]*orgConn{"org1": o1, "org2": o2}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/evaluate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Org  string   `json:"org"`
			Fn   string   `json:"fn"`
			Args []string `json:"args"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": "json: " + err.Error()})
			return
		}
		oc, ok := orgs[req.Org]
		if !ok {
			oc = o1
		}
		t0 := time.Now()
		res, err := oc.contract.Evaluate(req.Fn, client.WithArguments(req.Args...))
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": errText(err), "ms": ms(t0)})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "result": string(res), "ms": ms(t0)})
	})
	mux.HandleFunc("/submit", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Fn       string   `json:"fn"`
			Args     []string `json:"args"`
			TimeoutS float64  `json:"timeout_s"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": "json: " + err.Error()})
			return
		}
		if req.TimeoutS <= 0 {
			req.TimeoutS = 15
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutS*float64(time.Second)))
		defer cancel()
		t0 := time.Now()
		prop, err := o1.contract.NewProposal(req.Fn, client.WithArguments(req.Args...),
			client.WithEndorsingOrganizations("Org1MSP", "Org2MSP"))
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": errText(err), "ms": ms(t0)})
			return
		}
		tx, err := prop.EndorseWithContext(ctx)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": errText(err), "ms": ms(t0)})
			return
		}
		tEnd := ms(t0)
		commit, err := tx.SubmitWithContext(ctx)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": errText(err), "ms": ms(t0), "t_endorse_ms": tEnd})
			return
		}
		st, err := commit.StatusWithContext(ctx)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "err": "timeout: " + errText(err), "ms": ms(t0),
				"t_endorse_ms": tEnd, "txid": tx.TransactionID()})
			return
		}
		if !st.Successful {
			writeJSON(w, map[string]any{"ok": false, "err": "invalid tx: " + st.Code.String(), "ms": ms(t0),
				"t_endorse_ms": tEnd, "txid": tx.TransactionID()})
			return
		}
		total := ms(t0)
		writeJSON(w, map[string]any{"ok": true, "txid": tx.TransactionID(), "ms": total,
			"t_endorse_ms": tEnd, "t_commit_ms": total - tEnd, "block": st.BlockNumber})
	})

	addr := env("POTGW_ADDR", "127.0.0.1:7071")
	if !strings.HasPrefix(addr, "127.0.0.1:") && !strings.HasPrefix(addr, "localhost:") {
		log.Fatal("POTGW_ADDR doit rester local (127.0.0.1)")
	}
	log.Printf("potgw prêt sur %s — canal %s, chaincode %s, pairs org1+org2", addr, channel, cc)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
