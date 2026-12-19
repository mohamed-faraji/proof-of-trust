package main

// ═══════════════════════════════════════════════════════════════════════════
// PoT Chaincode v7.0 — Oracle vérifiable
//
// Principe : l'Oracle Gateway décide vite (chemin rapide) mais ne fait pas foi.
// Chaque décision est soumise avec l'observation brute signée par le device.
// À l'endossement, CHAQUE peer recalcule la décision avec la même fonction
// (potcore.Decide, identique bit à bit à l'implémentation Python de l'Oracle)
// à partir de l'état du device stocké dans le ledger. Si la décision annoncée
// par l'Oracle diffère, le peer refuse d'endosser : la transaction ne peut pas
// satisfaire la politique AND(Org1, Org2) et l'Oracle révoque l'accès accordé
// en attente de preuve (mode hybride sûr).
//
// L'état de confiance du device (historiques, CUSUM, fenêtres) vit ici ;
// l'Oracle n'en garde qu'une copie de travail.
// ═══════════════════════════════════════════════════════════════════════════

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"github.com/mohamed-faraji/potcc/potcore"
)

type PoTContract struct {
	contractapi.Contract
}

const (
	keyPolicyActive = "policy_active"
	adminMSP        = "Org1MSP" // administrateur de politique (à adapter : multi-signature en production)
)

func policyKey(h string) string    { return "policy_" + h }
func registryKey(id string) string { return "devreg_" + id }
func stateKey(id string) string    { return "devstate_" + id }
func recordKey(sid string) string  { return "rec_" + sid }

type DeviceRecord struct {
	DeviceID    string `json:"device_id"`
	Profile     string `json:"profile"`
	PubKey      string `json:"pubkey"`
	CatalogHash string `json:"catalog_hash"`
	SLC         int    `json:"sl_c"`
}

// TrustRecord : ce qui est inscrit pour chaque session (acceptée OU rejetée).
type TrustRecord struct {
	SessionID      string             `json:"session_id"`
	DeviceID       string             `json:"device_id"`
	Decision       *potcore.Decision  `json:"decision"`
	DecisionDigest string             `json:"decision_digest"`
	ObservationSHA string             `json:"observation_sha256"`
	PolicyHash     string             `json:"policy_hash"`
	OracleID       string             `json:"oracle_id"`
	TxTimestamp    int64              `json:"tx_ts"`
}

// ── Politique ──────────────────────────────────────────────────────────────

// SetPolicy enregistre une politique (octets canoniques) et l'active.
func (c *PoTContract) SetPolicy(ctx contractapi.TransactionContextInterface, policyJSON string) (string, error) {
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil || msp != adminMSP {
		return "", fmt.Errorf("SetPolicy réservé à %s", adminMSP)
	}
	p, err := potcore.LoadPolicy([]byte(policyJSON))
	if err != nil {
		return "", fmt.Errorf("politique invalide: %v", err)
	}
	if err := ctx.GetStub().PutState(policyKey(p.Hash()), []byte(policyJSON)); err != nil {
		return "", err
	}
	return p.Hash(), ctx.GetStub().PutState(keyPolicyActive, []byte(p.Hash()))
}

func (c *PoTContract) activePolicy(ctx contractapi.TransactionContextInterface) (*potcore.Policy, error) {
	h, err := ctx.GetStub().GetState(keyPolicyActive)
	if err != nil || h == nil {
		return nil, fmt.Errorf("aucune politique active")
	}
	raw, err := ctx.GetStub().GetState(policyKey(string(h)))
	if err != nil || raw == nil {
		return nil, fmt.Errorf("politique %s introuvable", h)
	}
	return potcore.LoadPolicy(raw)
}

// ── Enrôlement ─────────────────────────────────────────────────────────────

func (c *PoTContract) EnrollDevice(ctx contractapi.TransactionContextInterface,
	deviceID, profile, pubKeyHex, catalogHash string, slc int) error {
	if ex, _ := ctx.GetStub().GetState(registryKey(deviceID)); ex != nil {
		return fmt.Errorf("device %s déjà enrôlé", deviceID)
	}
	rec := DeviceRecord{deviceID, profile, pubKeyHex, catalogHash, slc}
	b, _ := json.Marshal(rec)
	if err := ctx.GetStub().PutState(registryKey(deviceID), b); err != nil {
		return err
	}
	sb, _ := json.Marshal(potcore.NewState(deviceID))
	return ctx.GetStub().PutState(stateKey(deviceID), sb)
}

func (c *PoTContract) loadDevice(ctx contractapi.TransactionContextInterface, id string) (*DeviceRecord, *potcore.State, error) {
	rb, err := ctx.GetStub().GetState(registryKey(id))
	if err != nil || rb == nil {
		return nil, nil, fmt.Errorf("device %s non enrôlé", id)
	}
	var reg DeviceRecord
	if err := json.Unmarshal(rb, &reg); err != nil {
		return nil, nil, err
	}
	sb, err := ctx.GetStub().GetState(stateKey(id))
	if err != nil || sb == nil {
		return nil, nil, fmt.Errorf("état de %s introuvable", id)
	}
	st := potcore.NewState(id)
	if err := json.Unmarshal(sb, st); err != nil {
		return nil, nil, err
	}
	st = st.Clone()
	return &reg, st, nil
}

// ── Sélection du challenge (chaque peer propose ; unanimité attendue) ─────

type ChallengeProposal struct {
	CapabilityID string  `json:"capability_id"`
	IGScore      float64 `json:"ig_score"`
	PolicyHash   string  `json:"policy_hash"`
	StateSession int     `json:"state_session"`
}

func (c *PoTContract) ProposeChallenge(ctx contractapi.TransactionContextInterface,
	deviceID, zone, catalogJSON, sessionSeed string, riskLevel, deadline float64) (*ChallengeProposal, error) {
	pol, err := c.activePolicy(ctx)
	if err != nil {
		return nil, err
	}
	reg, st, err := c.loadDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	var cat map[string]potcore.CatalogEntry
	if err := json.Unmarshal([]byte(catalogJSON), &cat); err != nil {
		return nil, fmt.Errorf("catalog invalide: %v", err)
	}
	capID, ig, err := pol.ProposeChallenge(st, reg.Profile, zone, cat, sessionSeed, riskLevel, deadline)
	if err != nil {
		return nil, err
	}
	return &ChallengeProposal{capID, potcore.Round3(ig), pol.Hash(), st.NSessions}, nil
}

// ── Décision vérifiable ────────────────────────────────────────────────────

// SubmitDecision : l'Oracle soumet l'observation brute et l'empreinte de sa
// décision. Le peer recalcule ; toute divergence fait échouer l'endossement.
func (c *PoTContract) SubmitDecision(ctx contractapi.TransactionContextInterface,
	observationJSON, claimedDigest, oracleID string) (*TrustRecord, error) {
	var obs potcore.Observation
	if err := json.Unmarshal([]byte(observationJSON), &obs); err != nil {
		return nil, fmt.Errorf("observation invalide: %v", err)
	}
	if obs.V != 7 {
		return nil, fmt.Errorf("version d'observation %d non supportée", obs.V)
	}
	if ex, _ := ctx.GetStub().GetState(recordKey(obs.SessionID)); ex != nil {
		return nil, fmt.Errorf("session %s déjà inscrite (rejeu)", obs.SessionID)
	}
	pol, err := c.activePolicy(ctx)
	if err != nil {
		return nil, err
	}
	reg, st, err := c.loadDevice(ctx, obs.DeviceID)
	if err != nil {
		return nil, err
	}
	if reg.Profile != obs.Profile {
		return nil, fmt.Errorf("profil %s différent du profil enrôlé %s", obs.Profile, reg.Profile)
	}
	d, post, err := pol.Decide(&obs, st, potcore.Registry{PubKey: reg.PubKey, CatalogHash: reg.CatalogHash})
	if err != nil {
		return nil, err
	}
	if d.Digest() != claimedDigest {
		// Refus d'endosser : l'Oracle annonce une décision que la politique
		// active ne produit pas sur ces preuves.
		return nil, fmt.Errorf("DECISION_MISMATCH session=%s recalcul=%s annonce=%s",
			obs.SessionID, d.Digest(), claimedDigest)
	}
	ts, _ := ctx.GetStub().GetTxTimestamp()
	oh := sha256.Sum256([]byte(observationJSON))
	rec := &TrustRecord{SessionID: obs.SessionID, DeviceID: obs.DeviceID, Decision: d,
		DecisionDigest: d.Digest(), ObservationSHA: hex.EncodeToString(oh[:]),
		PolicyHash: pol.Hash(), OracleID: oracleID, TxTimestamp: ts.GetSeconds()}
	rb, _ := json.Marshal(rec)
	if err := ctx.GetStub().PutState(recordKey(obs.SessionID), rb); err != nil {
		return nil, err
	}
	sb, _ := json.Marshal(post)
	if err := ctx.GetStub().PutState(stateKey(obs.DeviceID), sb); err != nil {
		return nil, err
	}
	// L'observation complète est émise en événement (preuve rejouable hors chaîne).
	_ = ctx.GetStub().SetEvent("PoTDecision", rb)
	return rec, nil
}

// VerifyDecision : même recalcul, en lecture seule (audit, tests, monitoring).
func (c *PoTContract) VerifyDecision(ctx contractapi.TransactionContextInterface,
	observationJSON string) (*potcore.Decision, error) {
	var obs potcore.Observation
	if err := json.Unmarshal([]byte(observationJSON), &obs); err != nil {
		return nil, err
	}
	pol, err := c.activePolicy(ctx)
	if err != nil {
		return nil, err
	}
	reg, st, err := c.loadDevice(ctx, obs.DeviceID)
	if err != nil {
		return nil, err
	}
	d, _, err := pol.Decide(&obs, st, potcore.Registry{PubKey: reg.PubKey, CatalogHash: reg.CatalogHash})
	return d, err
}

func (c *PoTContract) QueryRecord(ctx contractapi.TransactionContextInterface, sessionID string) (*TrustRecord, error) {
	b, err := ctx.GetStub().GetState(recordKey(sessionID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("session %s introuvable", sessionID)
	}
	var r TrustRecord
	return &r, json.Unmarshal(b, &r)
}

func (c *PoTContract) GetDeviceState(ctx contractapi.TransactionContextInterface, deviceID string) (string, error) {
	b, err := ctx.GetStub().GetState(stateKey(deviceID))
	if err != nil || b == nil {
		return "", fmt.Errorf("état de %s introuvable", deviceID)
	}
	return string(b), nil
}

func main() {
	cc, err := contractapi.NewChaincode(&PoTContract{})
	if err != nil {
		panic(err)
	}
	if err := cc.Start(); err != nil {
		panic(err)
	}
}
