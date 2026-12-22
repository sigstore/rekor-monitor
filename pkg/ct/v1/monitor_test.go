// Copyright 2024 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v1

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"

	google_asn1 "github.com/google/certificate-transparency-go/asn1"

	ct "github.com/google/certificate-transparency-go"
	ctclient "github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
	"github.com/sigstore/rekor-monitor/pkg/identity"
)

const (
	subjectName      = "test-subject"
	issuerName       = "test-issuer"
	organizationName = "test-org"
)

func TestScanEntryCertSubject(t *testing.T) {
	subjectCertID := identity.CertIdentityValue{CertSubject: subjectName, Issuers: []string{issuerName}}
	orgCertID := identity.CertIdentityValue{CertSubject: organizationName, Issuers: []string{}}

	testCases := map[string]struct {
		inputEntry   ct.LogEntry
		inputSubject identity.CertIdentityValue
		expectedVal  []identity.LogEntry
		expectedErr  bool
	}{
		"no matching subject": {
			inputEntry: ct.LogEntry{
				Index: 1,
				X509Cert: &x509.Certificate{
					Subject: pkix.Name{
						CommonName: subjectName,
					},
				},
			},
			inputSubject: identity.CertIdentityValue{CertSubject: "non-matching-subject"},
			expectedVal:  []identity.LogEntry{},
			expectedErr:  false,
		},
		"matching subject": {
			inputEntry: ct.LogEntry{
				Index: 1,
				X509Cert: &x509.Certificate{
					DNSNames:       []string{subjectName},
					EmailAddresses: []string{organizationName},
					Extensions: []pkix.Extension{
						{
							Id:    google_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
							Value: []byte(issuerName),
						},
					},
					Issuer: pkix.Name{
						CommonName: issuerName,
					},
				},
			},
			inputSubject: subjectCertID,
			expectedVal: []identity.LogEntry{
				{
					MatchedIdentity: subjectCertID,
					Index:           1,
					CertSubject:     subjectName,
					Issuer:          issuerName,
				},
			},
			expectedErr: false,
		},
		"matching organization": {
			inputEntry: ct.LogEntry{
				Index: 1,
				X509Cert: &x509.Certificate{
					DNSNames:       []string{subjectName},
					EmailAddresses: []string{organizationName},
					Extensions: []pkix.Extension{
						{
							Id:    google_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
							Value: []byte(issuerName),
						},
					},
					Issuer: pkix.Name{
						CommonName: issuerName,
					},
				},
			},
			inputSubject: orgCertID,
			expectedVal: []identity.LogEntry{
				{
					MatchedIdentity: orgCertID,
					Index:           1,
					CertSubject:     organizationName,
					Issuer:          issuerName,
				},
			},
			expectedErr: false,
		},
		"matching subject precertificate": {
			inputEntry: ct.LogEntry{
				Index: 1,
				Precert: &ct.Precertificate{
					TBSCertificate: &x509.Certificate{
						DNSNames:       []string{subjectName},
						EmailAddresses: []string{organizationName},
						Extensions: []pkix.Extension{
							{
								Id:    google_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
								Value: []byte(issuerName),
							},
						},
						Issuer: pkix.Name{
							CommonName: issuerName,
						},
					},
				},
			},
			inputSubject: subjectCertID,
			expectedVal: []identity.LogEntry{
				{
					MatchedIdentity: subjectCertID,
					Index:           1,
					CertSubject:     subjectName,
					Issuer:          issuerName,
				},
			},
			expectedErr: false,
		},
		"missing certs": {
			inputEntry: ct.LogEntry{
				Index: 1,
			},
			inputSubject: identity.CertIdentityValue{},
			expectedVal:  nil,
			expectedErr:  true,
		},
	}

	for testName, tc := range testCases {
		logEntries, err := ScanEntryCertSubject(tc.inputEntry, tc.inputSubject)
		if err != nil && !tc.expectedErr {
			t.Errorf("%s: received unexpected error scanning entry for subjects. Received \"%v\"", testName, err)
		}
		expected := tc.expectedVal
		if logEntries == nil {
			if expected != nil {
				t.Errorf("%s: received nil, expected log entry", testName)
			}
		} else {
			if !reflect.DeepEqual(logEntries, expected) {
				t.Errorf("%s: expected %v, received %v", testName, expected, logEntries)
			}
		}
	}
}

func TestScanEntryOIDExtension(t *testing.T) {
	cert, err := mockCertificateWithExtension(google_asn1.ObjectIdentifier{2, 5, 29, 17}, "test cert value")
	if err != nil {
		t.Errorf("Expected nil got %v", err)
	}
	unmatchedAsn1OID := asn1.ObjectIdentifier{2, 5, 29, 18}
	matchedAsn1OID := asn1.ObjectIdentifier{2, 5, 29, 17}
	extValueString := "test cert value"

	unmatchedOIDMatcher := identity.OIDMatcherValue{OID: unmatchedAsn1OID, ExtensionValues: []string{extValueString}}
	matchedOIDMatcher := identity.OIDMatcherValue{OID: matchedAsn1OID, ExtensionValues: []string{extValueString}}

	testCases := map[string]struct {
		inputEntry        ct.LogEntry
		inputOIDExtension identity.OIDMatcherValue
		expectedVal       []identity.LogEntry
		expectedErr       bool
	}{
		"no matching subject": {
			inputEntry: ct.LogEntry{
				Index:    1,
				X509Cert: cert,
			},
			inputOIDExtension: unmatchedOIDMatcher,
			expectedVal:       []identity.LogEntry{},
			expectedErr:       false,
		},
		"matching subject": {
			inputEntry: ct.LogEntry{
				Index:    1,
				X509Cert: cert,
			},
			inputOIDExtension: matchedOIDMatcher,
			expectedVal: []identity.LogEntry{
				{
					MatchedIdentity: matchedOIDMatcher,
					Index:           1,
					OIDExtension:    matchedAsn1OID,
					ExtensionValue:  extValueString,
				},
			},
			expectedErr: false,
		},
		"matching subject precertificate": {
			inputEntry: ct.LogEntry{
				Index: 1,
				Precert: &ct.Precertificate{
					TBSCertificate: cert,
				},
			},
			inputOIDExtension: matchedOIDMatcher,
			expectedVal: []identity.LogEntry{
				{
					MatchedIdentity: matchedOIDMatcher,
					Index:           1,
					OIDExtension:    matchedAsn1OID,
					ExtensionValue:  extValueString,
				},
			},
			expectedErr: false,
		},
		"missing certs": {
			inputEntry: ct.LogEntry{
				Index: 1,
			},
			inputOIDExtension: unmatchedOIDMatcher,
			expectedVal:       nil,
			expectedErr:       true,
		},
	}

	for testName, tc := range testCases {
		logEntries, err := ScanEntryOIDExtension(tc.inputEntry, tc.inputOIDExtension)
		if err != nil && !tc.expectedErr {
			t.Errorf("%s: received unexpected error scanning entry for oid extensions. Received \"%v\"", testName, err)
		}
		expected := tc.expectedVal
		if logEntries == nil {
			if expected != nil {
				t.Errorf("%s: received nil, expected log entry", testName)
			}
		} else {
			if !reflect.DeepEqual(logEntries, expected) {
				t.Errorf("%s: expected %v, received %v", testName, expected, logEntries)
			}
		}
	}
}

func TestMatchedIndices(t *testing.T) {
	extCert, err := mockCertificateWithExtension(google_asn1.ObjectIdentifier{2, 5, 29, 17}, "test cert value")
	if err != nil {
		t.Errorf("Expected nil got %v", err)
	}
	unmatchedAsn1OID := asn1.ObjectIdentifier{2, 5, 29, 18}
	matchedAsn1OID := asn1.ObjectIdentifier{2, 5, 29, 17}
	extValueString := "test cert value"
	extCert.Extensions = append(extCert.Extensions, pkix.Extension{
		Id:    google_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
		Value: []byte(issuerName),
	})
	inputEntries := []ct.LogEntry{
		{Index: 1,
			X509Cert: &x509.Certificate{
				DNSNames:       []string{subjectName},
				EmailAddresses: []string{organizationName},
				Extensions:     extCert.Extensions,
				Issuer: pkix.Name{
					CommonName: issuerName,
				},
			},
		},
	}
	subjectCertID := identity.CertIdentityValue{CertSubject: subjectName, Issuers: []string{issuerName}}
	matchedOIDMatcher := identity.OIDMatcherValue{OID: matchedAsn1OID, ExtensionValues: []string{extValueString}}

	testCases := map[string]struct {
		inputEntries         []ct.LogEntry
		inputMonitoredValues identity.MonitoredValues
		expected             []identity.LogEntry
	}{
		"empty case": {
			inputEntries:         []ct.LogEntry{},
			inputMonitoredValues: identity.MonitoredValues{},
			expected:             []identity.LogEntry{},
		},
		"no matching entries": {
			inputEntries: inputEntries,
			inputMonitoredValues: identity.MonitoredValues{
				identity.CertIdentityValue{
					CertSubject: "non-matched-subject",
				},
				identity.OIDMatcherValue{
					OID:             unmatchedAsn1OID,
					ExtensionValues: []string{"unmatched extension value"},
				},
			},
			expected: []identity.LogEntry{},
		},
		"matching certificate identity and issuer": {
			inputEntries: inputEntries,
			inputMonitoredValues: identity.MonitoredValues{
				subjectCertID,
			},
			expected: []identity.LogEntry{
				{
					MatchedIdentity: subjectCertID,
					Index:           1,
					CertSubject:     subjectName,
					Issuer:          issuerName,
				},
			},
		},
		"matching OID extension": {
			inputEntries: inputEntries,
			inputMonitoredValues: identity.MonitoredValues{
				matchedOIDMatcher,
			},
			expected: []identity.LogEntry{
				{
					MatchedIdentity: matchedOIDMatcher,
					Index:           1,
					OIDExtension:    matchedAsn1OID,
					ExtensionValue:  extValueString,
				},
			},
		},
		"matching certificate subject and issuer and OID extension": {
			inputEntries: inputEntries,
			inputMonitoredValues: identity.MonitoredValues{
				subjectCertID,
				matchedOIDMatcher,
			},
			expected: []identity.LogEntry{
				{
					MatchedIdentity: subjectCertID,
					Index:           1,
					CertSubject:     subjectName,
					Issuer:          issuerName,
				},
				{
					MatchedIdentity: matchedOIDMatcher,
					Index:           1,
					OIDExtension:    matchedAsn1OID,
					ExtensionValue:  extValueString,
				},
			},
		},
	}

	for _, tc := range testCases {
		matchedEntries, failedEntries, err := MatchedIndices(context.Background(), tc.inputEntries, tc.inputMonitoredValues, "", "")
		if err != nil {
			t.Errorf("error matching indices: %v", err)
		}
		expected := tc.expected
		if !reflect.DeepEqual(matchedEntries, expected) {
			t.Errorf("received %v, expected %v", matchedEntries, expected)
		}
		if len(failedEntries) > 0 {
			t.Errorf("received failed entries: %v", failedEntries)
		}
	}
}

// pagedLeaf returns valid LeafInput/ExtraData bytes for a minimal, self-signed
// X.509 CT leaf. The certificate is not inspected; only the count and order
// of entries GetCTLogEntries returns are.
func pagedLeaf(t *testing.T, timestamp uint64) ct.LeafEntry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ct.CreateX509MerkleTreeLeaf(ct.ASN1Cert{Data: der}, timestamp)
	leafInput, err := tls.Marshal(*leaf)
	if err != nil {
		t.Fatal(err)
	}
	extraData, err := tls.Marshal(ct.CertificateChain{})
	if err != nil {
		t.Fatal(err)
	}
	return ct.LeafEntry{LeafInput: leafInput, ExtraData: extraData}
}

// pagedCTServer serves get-entries for a log of n entries, returning at most
// pageSize of them per request and fewer at the end of the requested range,
// as RFC 6962 section 4.6 allows.
func pagedCTServer(t *testing.T, n, pageSize int) *httptest.Server {
	t.Helper()
	entries := make([]ct.LeafEntry, n)
	for i := range entries {
		entries[i] = pagedLeaf(t, uint64(i))
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		end, _ := strconv.Atoi(r.URL.Query().Get("end"))
		if end >= n {
			end = n - 1
		}
		if end-start+1 > pageSize {
			end = start + pageSize - 1
		}
		resp := ct.GetEntriesResponse{Entries: entries[start : end+1]}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Fatal(err)
		}
	}))
}

func TestGetCTLogEntriesPagesThroughTheWholeRange(t *testing.T) {
	hs := pagedCTServer(t, 10, 3)
	defer hs.Close()
	logClient, err := ctclient.New(hs.URL, http.DefaultClient, jsonclient.Options{})
	if err != nil {
		t.Fatal(err)
	}

	entries, err := GetCTLogEntries(context.Background(), logClient, 0, 9)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 10 {
		t.Fatalf("got %d entries, want 10", len(entries))
	}
	for i, e := range entries {
		if e.Index != int64(i) {
			t.Errorf("entry %d has index %d", i, e.Index)
		}
	}
}

func TestGetCTLogEntriesSingleUnfilledPage(t *testing.T) {
	// A page that comes back short of what was asked for, with nothing left
	// to fetch after it, must not be mistaken for a sign to keep paging.
	hs := pagedCTServer(t, 3, 10)
	defer hs.Close()
	logClient, err := ctclient.New(hs.URL, http.DefaultClient, jsonclient.Options{})
	if err != nil {
		t.Fatal(err)
	}

	entries, err := GetCTLogEntries(context.Background(), logClient, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
}
