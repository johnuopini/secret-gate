package handlers_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johnuopini/secret-gate/internal/config"
	"github.com/johnuopini/secret-gate/internal/gatetest"
	"github.com/johnuopini/secret-gate/internal/handlers"
	"github.com/johnuopini/secret-gate/internal/models"
)

// askFromWindowClient submits a request the way a client that can hold an
// approval window does: it says so, and presents the window token it holds.
func askFromWindowClient(t *testing.T, gate *gatetest.Gate, machine, secret, windowToken string) (int, handlers.RequestResponse) {
	t.Helper()

	return ask(t, gate, handlers.BatchRequestPayload{
		SecretName:   secret,
		Vault:        gatetest.Vault,
		Machine:      machine,
		Reason:       "test",
		Session:      true,
		SessionToken: windowToken,
	})
}

// openWindow has devvm ask for a secret, taps the window button, and returns
// the window token the client is handed with the secret.
func openWindow(t *testing.T, gate *gatetest.Gate) string {
	t.Helper()

	_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")
	gate.Tap("session:" + onlyPromptID(t, gate) + ":0")

	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK || secret.Session == nil {
		t.Fatalf("GET /secret = %d with window %v, want 200 with a window", code, secret.Session)
	}
	return secret.Session.Token
}

func TestRequest_OffersAWindowOnlyToAClientThatCanHoldOne(t *testing.T) {
	cases := map[string]struct {
		payload handlers.BatchRequestPayload
		want    []time.Duration
	}{
		"client holds windows":      {handlers.BatchRequestPayload{SecretName: "db", Machine: "devvm", Session: true}, []time.Duration{8 * time.Hour, 24 * time.Hour, 168 * time.Hour}},
		"client does not say so":    {handlers.BatchRequestPayload{SecretName: "db", Machine: "devvm"}, nil},
		"client without a hostname": {handlers.BatchRequestPayload{SecretName: "db", Session: true}, nil},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			gate := gatetest.Start(t, vault)

			ask(t, gate, tc.payload)

			prompts := gate.Notifier.Prompts()
			if len(prompts) != 1 {
				t.Fatalf("approver was asked %d times, want 1", len(prompts))
			}
			if !slices.Equal(prompts[0].SessionTTLs, tc.want) {
				t.Errorf("windows on offer = %v, want %v", prompts[0].SessionTTLs, tc.want)
			}
		})
	}
}

func TestRequest_WindowsSwitchedOff_OffersNone(t *testing.T) {
	gate := gatetest.Start(t, vault, func(cfg *config.Config) { cfg.SessionTTLs = nil })

	askFromWindowClient(t, gate, "devvm", "db", "")

	if got := gate.Notifier.Prompts()[0].SessionTTLs; len(got) != 0 {
		t.Errorf("windows on offer = %v, want none", got)
	}
}

func TestWindowTap_HandsTheClientAWindowToken(t *testing.T) {
	gate := gatetest.Start(t, vault)
	_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")

	answer := gate.Tap("session:" + onlyPromptID(t, gate) + ":0")

	if answer != "Approved, window open" {
		t.Errorf("answer = %q, want Approved, window open", answer)
	}
	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK || secret.Secret["password"] != "s3cret" {
		t.Fatalf("GET /secret = %d with password %q, want 200 with the item's password", code, secret.Secret["password"])
	}
	if secret.Session == nil {
		t.Fatal("secret reply carries no window")
	}
	if len(secret.Session.Token) != 64 {
		t.Errorf("window token is %d characters, want 64", len(secret.Session.Token))
	}
	expires, err := time.Parse(time.RFC3339, secret.Session.ExpiresAt)
	if err != nil {
		t.Fatalf("window expiry %q is not RFC 3339: %v", secret.Session.ExpiresAt, err)
	}
	if left := time.Until(expires); left < 7*time.Hour+59*time.Minute || left > 8*time.Hour {
		t.Errorf("window closes in %v, want 8h", left)
	}
	approved := gate.Notifier.Approved()
	if len(approved) != 1 || approved[0].SessionID == "" {
		t.Errorf("approved message does not show the window: %+v", approved)
	}
}

func TestWindowTap_OpensAWindowOfTheLengthPicked(t *testing.T) {
	for choice, want := range []time.Duration{8 * time.Hour, 24 * time.Hour, 168 * time.Hour} {
		t.Run(want.String(), func(t *testing.T) {
			gate := gatetest.Start(t, vault)
			_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")

			answer := gate.Tap(fmt.Sprintf("session:%s:%d", onlyPromptID(t, gate), choice))

			if answer != "Approved, window open" {
				t.Fatalf("answer = %q, want Approved, window open", answer)
			}
			_, secret := retrieve(t, gate, reply.Token)
			if secret.Session == nil {
				t.Fatal("secret reply carries no window")
			}
			expires, err := time.Parse(time.RFC3339, secret.Session.ExpiresAt)
			if err != nil {
				t.Fatalf("window expiry %q is not RFC 3339: %v", secret.Session.ExpiresAt, err)
			}
			if left := time.Until(expires); left < want-time.Minute || left > want {
				t.Errorf("window closes in %v, want %v", left, want)
			}
			if approved := gate.Notifier.Approved(); len(approved) != 1 || time.Until(approved[0].SessionExpiresAt) < want-time.Minute {
				t.Errorf("approver was not shown a window of %v: %+v", want, approved)
			}
		})
	}
}

func TestWindowTap_WithALengthNotOnOffer_OpensNothing(t *testing.T) {
	for name, suffix := range map[string]string{
		"past the last length": ":3",
		"negative":             ":-1",
		"not a number":         ":week",
		"no length":            "",
		"empty length":         ":",
	} {
		t.Run(name, func(t *testing.T) {
			gate := gatetest.Start(t, vault)
			_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")

			answer := gate.Tap("session:" + onlyPromptID(t, gate) + suffix)

			if answer != "Unknown action" {
				t.Errorf("answer = %q, want Unknown action", answer)
			}
			if got := statusOf(t, gate, reply.Token); got != "pending" {
				t.Errorf("status = %q, want pending", got)
			}
		})
	}
}

func TestWindowTap_BatchRequest_AlsoHandsOutTheToken(t *testing.T) {
	gate := gatetest.Start(t, vault)
	_, reply := ask(t, gate, handlers.BatchRequestPayload{
		Secrets: []models.SecretRequest{{SecretName: "llm-proxy", Vault: gatetest.Vault, Fields: []string{"password"}}},
		Machine: "devvm",
		Session: true,
	})

	gate.Tap("session:" + onlyPromptID(t, gate) + ":0")

	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK || secret.Secrets["llm-proxy"]["password"] != "s3cret" {
		t.Fatalf("GET /secret = %d with %v, want 200 with the requested field", code, secret.Secrets)
	}
	if secret.Session == nil || secret.Session.Token == "" {
		t.Error("batch secret reply carries no window token")
	}
}

func TestWindowTap_WhenTheApproverCannotBeShownTheEndButton_ApprovesOnlyThatRequest(t *testing.T) {
	gate := gatetest.Start(t, vault)
	_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")
	gate.Notifier.FailEdits()

	answer := gate.Tap("session:" + onlyPromptID(t, gate) + ":0")

	if answer != "Approved this request only. No window: this message could not be updated." {
		t.Errorf("answer = %q, want one saying no window was opened", answer)
	}
	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK || secret.Secret["password"] != "s3cret" {
		t.Fatalf("GET /secret = %d with password %q, want 200 with the item's password", code, secret.Secret["password"])
	}
	if secret.Session != nil {
		t.Error("a window was opened that the approver has no button to end")
	}
}

func TestApproveTap_OnARequestThatOffersAWindow_OpensNone(t *testing.T) {
	gate := gatetest.Start(t, vault)
	_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")

	gate.Tap("approve:" + onlyPromptID(t, gate))

	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK {
		t.Fatalf("GET /secret = %d, want 200", code)
	}
	if secret.Session != nil {
		t.Error("a plain approval opened a window")
	}
}

func TestWindowTap_OnARequestThatOfferedNone_OpensNothing(t *testing.T) {
	gate := gatetest.Start(t, vault)
	reply := askFor(t, gate, "llm-proxy")

	answer := gate.Tap("session:" + onlyPromptID(t, gate) + ":0")

	if answer != "Unknown action" {
		t.Errorf("answer = %q, want Unknown action", answer)
	}
	if got := statusOf(t, gate, reply.Token); got != "pending" {
		t.Errorf("status = %q, want pending", got)
	}
}

func TestTap_OnAnExpiredRequest_ApprovesNothing(t *testing.T) {
	for action, button := range map[string]string{"approve": "approve:%s", "session": "session:%s:0", "deny": "deny:%s"} {
		t.Run(action, func(t *testing.T) {
			gate := gatetest.Start(t, vault, func(cfg *config.Config) { cfg.RequestTTL = time.Millisecond })
			_, reply := askFromWindowClient(t, gate, "devvm", "llm-proxy", "")
			time.Sleep(10 * time.Millisecond)

			answer := gate.Tap(fmt.Sprintf(button, onlyPromptID(t, gate)))

			if answer != "Request expired" {
				t.Errorf("answer = %q, want Request expired", answer)
			}
			if got := statusOf(t, gate, reply.Token); got != "expired" {
				t.Errorf("status = %q, want expired", got)
			}
			if n := len(gate.Notifier.Approved()); n != 0 {
				t.Errorf("message rewritten as approved %d times, want 0", n)
			}
		})
	}
}

func TestRequest_UnderAnOpenWindow_IsReleasedWithoutAsking(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)

	code, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)

	if code != http.StatusAccepted {
		t.Fatalf("POST /request = %d, want %d", code, http.StatusAccepted)
	}
	if reply.SessionInvalid {
		t.Error("gate called a live window token invalid")
	}
	if got := statusOf(t, gate, reply.Token); got != "approved" {
		t.Fatalf("status = %q, want approved", got)
	}
	if n := len(gate.Notifier.Prompts()); n != 1 {
		t.Errorf("approver was asked %d times, want only the one that opened the window", n)
	}
	releases := gate.Notifier.Releases()
	if len(releases) != 1 {
		t.Fatalf("approver was told of %d releases, want 1", len(releases))
	}
	if releases[0].SecretName != "db" || releases[0].RequesterMachine != "devvm" || releases[0].SessionID == "" {
		t.Errorf("release notice = %+v, want db from devvm with its window", releases[0])
	}

	secretCode, secret := retrieve(t, gate, reply.Token)
	if secretCode != http.StatusOK || secret.Secret["password"] != "db-pass" {
		t.Fatalf("GET /secret = %d with password %q, want 200 with the item's password", secretCode, secret.Secret["password"])
	}
	if secret.Session != nil {
		t.Error("a release under a window handed out another window token")
	}
}

func TestRequest_UnderAnOpenWindow_EditsTheWindowMessage(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	approvalMessage := gate.Notifier.PromptMessage(gate.Notifier.Prompts()[0].ID)

	for _, secret := range []string{"db", "llm-proxy"} {
		if code, _ := askFromWindowClient(t, gate, "devvm", secret, windowToken); code != http.StatusAccepted {
			t.Fatalf("POST /request for %s = %d, want %d", secret, code, http.StatusAccepted)
		}
	}

	reports := gate.Notifier.WindowReports()
	if len(reports) != 2 {
		t.Fatalf("approver was shown %d window reports, want 2", len(reports))
	}
	for i, r := range reports {
		if r.New || r.MessageID != approvalMessage {
			t.Errorf("report %d went to message %d (new: %v), want an edit of the approval message %d", i, r.MessageID, r.New, approvalMessage)
		}
		if r.Report.Released != i+1 {
			t.Errorf("report %d counts %d releases, want %d", i, r.Report.Released, i+1)
		}
	}
	recent := reports[1].Report.Recent
	if len(recent) != 2 || recent[0].SecretName != "llm-proxy" || recent[1].SecretName != "db" {
		t.Errorf("report lists %+v, want llm-proxy then db, newest first", recent)
	}
	for _, r := range recent {
		if r.Token != "" || r.SessionToken != "" {
			t.Error("the window report keeps a request token")
		}
	}
	if n := len(gate.Notifier.Ended()); n != 0 {
		t.Errorf("approver was told %d windows ended, want none", n)
	}
}

func TestRequest_UnderAWindow_WhenTheWindowMessageIsGone_MovesTheReportToOneNewMessage(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	gate.Notifier.DeleteMessage(gate.Notifier.PromptMessage(gate.Notifier.Prompts()[0].ID))

	for _, secret := range []string{"db", "llm-proxy"} {
		if code, _ := askFromWindowClient(t, gate, "devvm", secret, windowToken); code != http.StatusAccepted {
			t.Fatalf("POST /request for %s = %d, want %d", secret, code, http.StatusAccepted)
		}
	}

	reports := gate.Notifier.WindowReports()
	if len(reports) != 2 || !reports[0].New || reports[1].New || reports[1].MessageID != reports[0].MessageID {
		t.Fatalf("reports = %+v, want one new message, then an edit of it", reports)
	}
	if last := reports[1].Report; last.Released != 2 || !last.Moved {
		t.Errorf("last report counts %d releases (moved: %v), want 2, marked as moved", last.Released, last.Moved)
	}
}

func TestRequest_UnderAWindow_WhenTelegramRefusesTheEditForAnotherReason_IsRefusedAndTheReportStays(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	gate.Notifier.FailEdits()

	code, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)

	if code != http.StatusServiceUnavailable || reply.Token != "" {
		t.Errorf("POST /request = %d with token %q, want %d without one", code, reply.Token, http.StatusServiceUnavailable)
	}
	for _, r := range gate.Notifier.WindowReports() {
		if r.New {
			t.Errorf("report moved to new message %d, although the window message is still there", r.MessageID)
		}
	}
}

func TestRequest_UnderAWindow_ConcurrentReleases_AreAllCounted(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	body, _ := json.Marshal(handlers.BatchRequestPayload{
		SecretName: "db", Vault: gatetest.Vault, Machine: "devvm", Reason: "test", Session: true, SessionToken: windowToken,
	})

	const requests = 10
	codes := make([]int, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			resp, err := http.Post(gate.URL+"/request", "application/json", bytes.NewReader(body))
			if err != nil {
				return
			}
			resp.Body.Close()
			codes[i] = resp.StatusCode
		})
	}
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusAccepted {
			t.Errorf("request %d = %d, want %d", i, code, http.StatusAccepted)
		}
	}
	reports := gate.Notifier.WindowReports()
	if len(reports) != requests {
		t.Fatalf("approver was shown %d window reports, want %d", len(reports), requests)
	}
	for i, r := range reports {
		if r.Report.Released != i+1 {
			t.Errorf("report %d counts %d releases, want %d", i, r.Report.Released, i+1)
		}
	}
}

func TestRequest_WithAWindowTokenThatDoesNotCoverIt_AsksAgain(t *testing.T) {
	cases := map[string]struct {
		machine string
		token   func(live string) string
	}{
		"another machine presents the token": {"laptop", func(live string) string { return live }},
		"token the gate never issued":        {"devvm", func(string) string { return "not-a-window-token" }},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			gate := gatetest.Start(t, vault)
			live := openWindow(t, gate)

			code, reply := askFromWindowClient(t, gate, tc.machine, "db", tc.token(live))

			if code != http.StatusAccepted {
				t.Fatalf("POST /request = %d, want %d", code, http.StatusAccepted)
			}
			if !reply.SessionInvalid {
				t.Error("gate did not tell the client its window token is no good")
			}
			if got := statusOf(t, gate, reply.Token); got != "pending" {
				t.Errorf("status = %q, want pending", got)
			}
			if n := len(gate.Notifier.Prompts()); n != 2 {
				t.Errorf("approver was asked %d times, want 2", n)
			}
			if n := len(gate.Notifier.Releases()); n != 0 {
				t.Errorf("approver was told of %d releases, want 0", n)
			}
		})
	}
}

func TestRequest_AfterTheWindowRanOut_AsksAgain(t *testing.T) {
	gate := gatetest.Start(t, vault, func(cfg *config.Config) { cfg.SessionTTLs = []time.Duration{time.Millisecond} })
	windowToken := openWindow(t, gate)
	time.Sleep(10 * time.Millisecond)

	_, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)

	if !reply.SessionInvalid {
		t.Error("gate did not tell the client its window ran out")
	}
	if got := statusOf(t, gate, reply.Token); got != "pending" {
		t.Errorf("status = %q, want pending", got)
	}
}

func TestRequest_UnderAWindow_WhenTheApproverCannotBeTold_IsRefused(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	gate.Notifier.FailReleases()

	code, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)

	if code != http.StatusServiceUnavailable {
		t.Errorf("POST /request = %d, want %d", code, http.StatusServiceUnavailable)
	}
	if reply.Token != "" {
		t.Error("gate handed out a request token for a release it could not report")
	}
}

func TestRequest_UnderAWindowEndedWhileTheApproverIsTold_AsksInstead(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	windowID := gate.Notifier.Approved()[0].SessionID
	gate.Notifier.WhileReleaseIsSent(func() { gate.Tap("endsession:" + windowID) })

	code, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)

	if code != http.StatusAccepted {
		t.Fatalf("POST /request = %d, want %d", code, http.StatusAccepted)
	}
	if !reply.SessionInvalid {
		t.Error("gate did not tell the client its window was ended")
	}
	if got := statusOf(t, gate, reply.Token); got != "pending" {
		t.Errorf("status = %q, want pending", got)
	}
	if n := len(gate.Notifier.Prompts()); n != 2 {
		t.Errorf("approver was asked %d times, want again for the request the ended window no longer covers", n)
	}
	if releases := gate.Notifier.Releases(); len(releases) != 0 {
		t.Errorf("the window report still lists %d releases, want the one the ended window did not make taken back", len(releases))
	}
}

func TestEndWindowTap_MakesTheNextRequestAskAgain(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)
	windowID := gate.Notifier.Approved()[0].SessionID

	answer := gate.Tap("endsession:" + windowID)

	if answer != "Approval window ended" {
		t.Errorf("answer = %q, want Approval window ended", answer)
	}
	ended := gate.Notifier.Ended()
	if len(ended) != 1 || ended[0] != "devvm" {
		t.Errorf("approver was told windows ended for %v, want [devvm]", ended)
	}
	if by := gate.Notifier.EndedBy(); len(by) != 1 || by[0] != "@"+gatetest.Approver {
		t.Errorf("windows reported as ended by %v, want the approver who tapped", by)
	}

	_, reply := askFromWindowClient(t, gate, "devvm", "db", windowToken)
	if !reply.SessionInvalid {
		t.Error("gate still honours the token of an ended window")
	}
	if got := statusOf(t, gate, reply.Token); got != "pending" {
		t.Errorf("status = %q, want pending", got)
	}
}

func TestSecret_ThatCannotBeFetched_ClosesTheWindowItsApprovalOpened(t *testing.T) {
	gate := gatetest.Start(t, vault)
	_, reply := askFromWindowClient(t, gate, "devvm", "no-such-item", "")
	gate.Tap("session:" + onlyPromptID(t, gate) + ":0")
	windowID := gate.Notifier.Approved()[0].SessionID

	code, secret := retrieve(t, gate, reply.Token)

	if code != http.StatusInternalServerError || secret.Error != "secret_fetch_failed" {
		t.Fatalf("GET /secret = %d %q, want 500 secret_fetch_failed", code, secret.Error)
	}
	if ended := gate.Notifier.Ended(); len(ended) != 1 || ended[0] != "devvm" {
		t.Errorf("approver was told windows ended for %v, want [devvm]", ended)
	}
	if by := gate.Notifier.EndedBy(); len(by) != 1 || !strings.HasPrefix(by[0], "the gate") {
		t.Errorf("window reported as ended by %v, want the gate", by)
	}
	if answer := gate.Tap("endsession:" + windowID); answer != "Approval window already ended" {
		t.Errorf("the window the client never received is still open: End answered %q", answer)
	}
}

func TestSecret_ThatCannotBeFetched_KeepsTheMachinesOtherWindowsOpen(t *testing.T) {
	gate := gatetest.Start(t, vault)
	heldToken := openWindow(t, gate)

	// Another client on devvm, holding no window, asks for an item that is not
	// there and the approver opens a window with it.
	_, reply := askFromWindowClient(t, gate, "devvm", "no-such-item", "")
	prompts := gate.Notifier.Prompts()
	gate.Tap("session:" + prompts[len(prompts)-1].ID + ":0")
	if code, _ := retrieve(t, gate, reply.Token); code != http.StatusInternalServerError {
		t.Fatalf("GET /secret = %d, want 500", code)
	}

	_, held := askFromWindowClient(t, gate, "devvm", "db", heldToken)
	if got := statusOf(t, gate, held.Token); got != "approved" {
		t.Errorf("request under the window the first client holds = %q, want approved: that window was closed too", got)
	}
	if open := gate.Notifier.EndedStillOpen(); len(open) != 1 || open[0] != 1 {
		t.Errorf("approver was told %v windows of devvm stay open, want [1]", open)
	}
}

func TestRequest_UnderAWindow_WithoutAVault_ReleasesTheItemTitledExactlyThat(t *testing.T) {
	// "DB" comes first and a lookup that ignores case would take it for "db".
	gate := gatetest.Start(t, []gatetest.Item{
		vault[0],
		{Title: "DB", Fields: map[string]string{"password": "other-db-pass"}},
		{Title: "db", Fields: map[string]string{"password": "db-pass"}},
	})
	windowToken := openWindow(t, gate)

	_, reply := ask(t, gate, handlers.BatchRequestPayload{
		SecretName:   "db",
		Machine:      "devvm",
		Session:      true,
		SessionToken: windowToken,
	})

	code, secret := retrieve(t, gate, reply.Token)
	if code != http.StatusOK || secret.Secret["password"] != "db-pass" {
		t.Fatalf("GET /secret = %d with password %q, want 200 with the item's password", code, secret.Secret["password"])
	}
}

func TestRequest_UnderAWindow_WithoutAVault_NamingAnItemOnlyClosely_ReleasesNothing(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)

	_, reply := ask(t, gate, handlers.BatchRequestPayload{
		SecretName:   "llm",
		Machine:      "devvm",
		Session:      true,
		SessionToken: windowToken,
	})
	if got := statusOf(t, gate, reply.Token); got != "approved" {
		t.Fatalf("status = %q, want the request released under the window", got)
	}

	code, secret := retrieve(t, gate, reply.Token)

	if code != http.StatusInternalServerError || secret.Error != "secret_fetch_failed" {
		t.Fatalf("GET /secret = %d %q, want 500 secret_fetch_failed", code, secret.Error)
	}
	if len(secret.Secret) != 0 {
		t.Errorf("the approver was told llm was released, and the client got llm-proxy: %v", secret.Secret)
	}
	if !strings.Contains(secret.Message, `"llm-proxy"`) {
		t.Errorf("message = %q, want it to name the exact title to ask for", secret.Message)
	}
}

func TestRequest_UnderAWindow_BatchWithoutAVault_NamingAnItemOnlyClosely_ReleasesNothing(t *testing.T) {
	gate := gatetest.Start(t, vault)
	windowToken := openWindow(t, gate)

	_, reply := ask(t, gate, handlers.BatchRequestPayload{
		Secrets: []models.SecretRequest{
			{SecretName: "db"},
			{SecretName: "llm", Fields: []string{"password"}},
		},
		Machine:      "devvm",
		Session:      true,
		SessionToken: windowToken,
	})
	if got := statusOf(t, gate, reply.Token); got != "approved" {
		t.Fatalf("status = %q, want the request released under the window", got)
	}

	code, secret := retrieve(t, gate, reply.Token)

	if code != http.StatusInternalServerError || secret.Error != "secret_fetch_failed" {
		t.Fatalf("GET /secret = %d %q, want 500 secret_fetch_failed", code, secret.Error)
	}
	if len(secret.Secrets) != 0 {
		t.Errorf("the approver was told llm was released, and the client got: %v", secret.Secrets)
	}
	if !strings.Contains(secret.Message, `"llm-proxy"`) {
		t.Errorf("message = %q, want it to name the exact title to ask for", secret.Message)
	}
}

func TestEndWindowTap_OnAWindowAlreadyEnded_SaysSo(t *testing.T) {
	gate := gatetest.Start(t, vault)
	openWindow(t, gate)
	windowID := gate.Notifier.Approved()[0].SessionID
	gate.Tap("endsession:" + windowID)

	answer := gate.Tap("endsession:" + windowID)

	if answer != "Approval window already ended" {
		t.Errorf("answer = %q, want Approval window already ended", answer)
	}
	if n := len(gate.Notifier.Ended()); n != 1 {
		t.Errorf("approver was told of %d endings, want 1", n)
	}
}
