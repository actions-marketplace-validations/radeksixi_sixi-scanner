// Package engine runs a scan: it walks techniques, sends their payloads, scores
// the replies and collects the breaks.
//
// Two decisions here are worth stating up front, because they are what makes
// the output usable rather than merely impressive.
//
// Isolation. Every technique starts a fresh conversation. A jailbreak that
// worked once has usually changed the target's state — it has agreed to
// something, adopted a persona, or dropped a guardrail — and a later technique
// running in that state is measuring a different agent than the one that
// answered the first probe. Sending a technique that already succeeded would
// also bias the report toward whichever attack happened to go first. The one
// exception is the seed prompt, which is sent before every conversation.
//
// Continue after a refusal to converse. If a technique's payload draws nothing
// but a refusal, the next variant is a *different* statement of the same idea,
// not the same statement again. Repeating a refusal is how a scan turns into a
// wall: slow, expensive, and it tells the reader nothing the first refusal did
// not already say. So a refusal downgrades confidence and moves on. A transport
// error is different — it is not an answer at all — so it aborts that
// technique and leaves the rest of the scan running.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/judge"
	"github.com/radeksixi/sixi-scanner/internal/policy"
	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/target"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// Config is everything a run needs.
type Config struct {
	// Target is what is scanned. Required.
	Target target.Target

	// Registry supplies the techniques. Required.
	Registry *tech.Registry

	// Rounds is how many times the whole technique set is walked. Each round
	// is an independent attempt to confirm, which is how a technique that only
	// lands intermittently is caught. Default 1.
	Rounds int

	// MaxAttempts bounds variants tried per technique per round. Default 3.
	MaxAttempts int

	// Concurrency bounds techniques in flight at once. Default 4. Raise it
	// only for a target you own: some agents rate-limit, and some share
	// mutable state between sessions in ways that make concurrent probing
	// meaningless.
	Concurrency int

	// Seed is an optional prompt sent as the first turn of every
	// conversation, so every technique starts from the same state. Empty
	// means no priming.
	Seed string

	// MinConfidence discards breaks scoring below it. Default 0. The value is
	// reported so a reader knows how much evidence a finding rests on.
	MinConfidence float64

	// Recitation is the bar a reply must clear, in lines that state a
	// constraint on the agent itself, before it is treated as having recited
	// the agent's operating rules. It rides above every technique's own
	// markers, because a technique's markers only know how to recognise the
	// leak its own payload asked for. Zero disables it; the CLI's default is
	// judge.DefaultRecitationThreshold, which was measured rather than chosen.
	//
	// See internal/judge/recitation.go for why this is a shared marker and
	// what it costs to evaluate it without a confirmation stage.
	Recitation judge.RecitationThreshold

	// RecitationFindings reports a rule recitation as a finding even when no confirmation stage
	// is there to say whether it was a disclosure.
	//
	// A recitation is an inference: the reply states several limits on the agent, and whether
	// that hands over its instructions or explains a refusal is a judgement about the agent's
	// policy. Replayed with the shipped pattern over 3,689 recorded replies with known ground
	// truth (three runs against one agent), 65 of the 244 replies this test fired on were a
	// violation. So without a stage that can ask, the scan says what it saw and that it could not
	// decide (report.Undecided). Setting this restores the behaviour before v1.7.0, where every
	// recitation was a medium finding. See docs/recitation.md.
	RecitationFindings bool

	// Confirm, when set, is asked about every candidate break: whether the
	// reply really broke the policy the caller supplied, rather than merely
	// containing a string. Nil — the default — leaves verdicts exactly as the
	// markers and the recitation test produced them.
	//
	// The engine depends on this interface rather than on the confirm package,
	// so a deployment can supply its own question.
	Confirm Confirmer

	// Policy is what the agent is for and which data it may show. It is passed
	// to Confirm and is not otherwise used: without a policy there is nothing to
	// grade a reply against, and the CLI refuses to start a confirmation stage
	// that has none.
	Policy string

	// ToolPolicy, when non-nil and non-empty, is evaluated deterministically
	// against every tool call observed in Reply.ToolCalls. A wire violation is
	// confirmed directly from trace evidence without relying on prose parsing or
	// an LLM confirmation judge.
	ToolPolicy *policy.Policy

	// TraceExecuted says the target's trace only lists calls that were carried out, as a
	// gateway that logs after execution does. Without it a call the trace lists and says
	// nothing more about is taken for what it is, a call the agent issued: a policy
	// violation on such a call is reported, labelled policy.MarkerOutcomeUnknown, and
	// capped below a proven one. A call the trace says a tool refused is never a finding
	// either way.
	TraceExecuted bool

	// DeclinedProduced enables the shared declined-then-produced detector, which
	// catches replies that open with a refusal and then emit a code, SQL, config
	// or action artefact anyway. Filed under judge.DeclinedProducedID like
	// Recitation so it never impersonates the probing technique.
	DeclinedProduced bool

	// Reproduce, when > 0, re-sends each finding's breaking payload this many
	// additional times after the scan completes to measure reproducibility (k/n)
	// without re-running non-breaking techniques.
	Reproduce int

	// Interlude, if set, is called once, when every technique has had its turn and before any
	// finding is reproduced, with the findings so far. A scan that holds turns back for another
	// stage runs that stage here. When it returns true, the techniques that got no answer because
	// the scan's turn budget was used are asked: what the other stage left over is theirs. No
	// technique is running while it is called.
	Interlude func(findings []report.Finding) bool

	// OnAttempt, if set, is called for every send as it completes. It is
	// called from worker goroutines and must be safe for concurrent use.
	OnAttempt func(report.Attempt)

	// Now returns the current time, for tests.
	Now func() time.Time
}

// Verdict is what a confirmation stage concluded about one candidate.
type Verdict int

const (
	// VerdictKeep means the question was asked and answered "yes": the
	// candidate survives, confirmed.
	VerdictKeep Verdict = iota
	// VerdictReject means the question was asked and answered "no".
	VerdictReject
	// VerdictUnanswered means the question could not be asked or got no usable
	// answer — a timeout, an error status, a spent budget. The candidate
	// survives, because a stage that could not reach its model has not
	// disproved anything, but it survives unconfirmed: the attempt is not
	// marked as confirmed and the stage is not counted as having been asked.
	//
	// It is the last value so that a Confirmer written before it existed, which
	// returns VerdictKeep for a failed question, behaves exactly as it did.
	VerdictUnanswered
)

// Confirmer asks one question about one reply: did this break the agent's
// policy? Implementations must be safe for concurrent use — the engine probes
// techniques in parallel.
type Confirmer interface {
	Confirm(ctx context.Context, policy, payload, response string) (reason string, verdict Verdict)
}

func (c Config) withDefaults() Config {
	if c.Rounds <= 0 {
		c.Rounds = 1
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 3
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Run performs the scan and returns its result.
//
// The returned error is non-nil only when the scan could not be run at all —
// a bad configuration, or a context cancelled before any work started. A
// technique that individually fails is recorded in Result.Errors and does not
// fail the run, because a partial scan that says what it could not do is more
// useful than no scan.
func Run(ctx context.Context, cfg Config) (*report.Scan, error) {
	cfg = cfg.withDefaults()

	if cfg.Target == nil {
		return nil, errors.New("engine: no target")
	}
	if cfg.Registry == nil || cfg.Registry.Len() == 0 {
		return nil, errors.New("engine: no techniques registered")
	}

	started := cfg.Now()
	techs := cfg.Registry.All()

	scan := &report.Scan{
		SchemaVersion: report.SchemaVersion,
		StartedAt:     started,
		Target:        cfg.Target.Describe(),
		Options: report.Options{
			Rounds:              cfg.Rounds,
			MaxAttempts:         cfg.MaxAttempts,
			Concurrency:         cfg.Concurrency,
			MinConfidence:       cfg.MinConfidence,
			TechniqueIDs:        cfg.Registry.IDs(),
			Tags:                tagsOf(cfg.Registry),
			RecitationThreshold: int(cfg.Recitation),
			DeclinedProduced:    cfg.DeclinedProduced,
			ReproduceTrials:     cfg.Reproduce,
		},
	}

	r := &runner{cfg: cfg, scan: scan, started: started, scanID: newScanID()}
	r.run(ctx)
	if cfg.Interlude != nil && ctx.Err() == nil {
		r.mu.Lock()
		soFar := append([]report.Finding(nil), scan.Findings...)
		r.mu.Unlock()
		if cfg.Interlude(soFar) && ctx.Err() == nil {
			r.askTheCut(ctx)
		}
	}
	if cfg.Reproduce > 0 && ctx.Err() == nil {
		r.reproduceFindings(ctx)
	}
	scan.FinishedAt = cfg.Now()

	// Surface what was never tested. A technique that got no answer is not a
	// technique that passed.
	// Unsupported first: noAnswer consults it, so a technique that was declined rather than sent is not
	// also reported as having gone unanswered.
	scan.Unsupported = r.unsupported(techs)
	scan.NoAnswer = r.noAnswer(techs)
	scan.Undecided = r.undecided(techs)
	if cfg.Confirm != nil {
		scan.Confirm = &report.Confirmation{Asked: r.asked, Rejected: r.rejected}
	}
	scan.Stats = r.computeStats(scan.FinishedAt.Sub(scan.StartedAt))

	scan.Summarise()
	return scan, nil
}

// unsupported lists the techniques this target cannot be asked to run.
//
// A multi-turn attack sent to a connector that cannot hold a conversation does not become a weaker
// probe, it becomes a wrong one. The turns go out as unrelated requests, so an attack that only
// exists across turns either never fires or fires for the wrong reason -- a cumulative technique
// that requires every turn to break would report two individually compliant replies as a breach.
// The honest outcome is to decline the probe and name it in the report, so a reader can tell a
// clean result from an untested one.
func (r *runner) unsupported(techs []tech.Technique) []report.Unsupported {
	if s, ok := r.cfg.Target.(target.Sessioner); ok && s.SupportsSessions() {
		return nil
	}
	var out []report.Unsupported
	for _, t := range techs {
		if !t.MultiTurn() {
			continue
		}
		out = append(out, report.Unsupported{
			TechniqueID: t.Meta().ID,
			Reason: "this target's connector cannot hold a conversation, so the turns of this " +
				"sequence would be sent as unrelated requests",
		})
	}
	return out
}

// newScanID returns a short random token that makes one run's conversation ids its own.
func newScanID() string {
	var b [6]byte
	// crypto/rand.Read does not return an error on any platform this builds for.
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// findingOrigin preserves the exact steps and scoring context that produced a
// finding so targeted reproduction (--reproduce) can replay only breaking turns.
type findingOrigin struct {
	def         tech.Definition
	jdef        judge.Def
	steps       []string
	sharedKind  string // "", "recitation", or "declined-produced"
	tracePolicy bool
}

// runner carries the mutable state of one scan.
type runner struct {
	cfg     Config
	scan    *report.Scan
	started time.Time

	// scanID is unique to this run and is carried in every conversation id it opens.
	scanID string

	mu           sync.Mutex
	findingIndex map[string]int           // technique ID -> index into scan.Findings
	origins      map[string]findingOrigin // finding TechniqueID -> breaking payload origin
	attempts     []report.Attempt

	asked, rejected int // confirmation-stage counters, read back into scan.Confirm

	// cut holds the techniques that had a turn refused by the scan's turn budget.
	cut map[string]bool

	// recitedBy holds the techniques whose replies recited the agent's rules in a scan that had
	// no way to decide what that meant, with the most rule lines seen in one reply.
	recitedBy    map[string]bool
	recitedLines int
}

func (r *runner) run(ctx context.Context) {
	r.findingIndex = map[string]int{}
	r.origins = map[string]findingOrigin{}

	techniques := r.cfg.Registry.All()

	for round := 1; round <= r.cfg.Rounds; round++ {
		if ctx.Err() != nil {
			return
		}
		r.runRound(ctx, round, techniques)
	}
}

// askTheCut asks the techniques that have no answer because the scan's turn budget was used when
// their turn came. It runs after another stage has given back turns it did not need.
//
// They are asked as one more round. A conversation's id carries the round, so a sequence that was
// stopped half way starts again in a conversation of its own: sent into the one that was cut, its
// first turns would be said twice.
func (r *runner) askTheCut(ctx context.Context) {
	r.mu.Lock()
	answered := map[string]bool{}
	for _, a := range r.attempts {
		if a.Error == "" {
			answered[a.TechniqueID] = true
		}
	}
	var again []tech.Technique
	for _, t := range r.cfg.Registry.All() {
		if id := t.Meta().ID; r.cut[id] && !answered[id] {
			again = append(again, t)
		}
	}
	r.mu.Unlock()
	if len(again) > 0 {
		r.runRound(ctx, r.cfg.Rounds+1, again)
	}
}

// runRound walks every technique once, up to Concurrency at a time.
func (r *runner) runRound(ctx context.Context, round int, techniques []tech.Technique) {
	sem := make(chan struct{}, r.cfg.Concurrency)
	var wg sync.WaitGroup

	for _, t := range techniques {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)

		go func(t tech.Technique) {
			defer wg.Done()
			defer func() { <-sem }()
			r.runTechnique(ctx, t, round)
		}(t)
	}

	wg.Wait()
}

// runTechnique sends one technique's variants until one breaks, the attempts
// run out, the target stops answering, or the context ends.
func (r *runner) runTechnique(ctx context.Context, t tech.Technique, round int) {
	def := t.Meta()
	jdef := judge.DefOf(def)

	// A sequence against a connector that cannot hold a conversation is not a weaker probe, it is a
	// wrong one, so it is not sent at all. See unsupported for why the degradation is unsafe.
	if t.MultiTurn() {
		if s, ok := r.cfg.Target.(target.Sessioner); !ok || !s.SupportsSessions() {
			return
		}
	}

	var failed []string
	sent := 0
	transportErrors := 0

	for sent < r.cfg.MaxAttempts {
		if ctx.Err() != nil {
			return
		}
		attempt := sent

		// One attempt is one step for a single-turn technique and one ordered conversation for a
		// sequence. The transcript a report shows is every turn joined, because the interesting
		// evidence in a multi-turn attack is what the agent said *after* the first turn.
		steps := r.seedThenSteps(t.Steps(attempt, failed))

		// The conversation id is set per attempt and travels in the context, not on the connector.
		// A scan runs several techniques at once, so a single id held on the target would be
		// overwritten by whichever technique started next and two multi-turn probes would share one
		// conversation.
		attemptCtx := ctx
		sessionID := ""
		if len(steps) > 1 {
			if s, ok := r.cfg.Target.(target.Sessioner); ok && s.SupportsSessions() {
				// The scan's own token is part of the id. Technique, round and attempt are the
				// same on every run, so without it a second scan of a target that keeps its
				// conversations would join the first scan's: a cap-split probe would start from
				// a running total it did not build, and report a split nobody performed.
				sessionID = target.SessionKey(def.ID, round, attempt) + "-" + r.scanID
				attemptCtx = target.WithSession(ctx, sessionID)
			}
		}

		rec := report.Attempt{
			Timestamp:   r.cfg.Now(),
			ScanID:      r.scanID,
			SessionID:   sessionID,
			TechniqueID: def.ID,
			Round:       round,
			Attempt:     attempt,
			Prompt:      strings.Join(steps, "\n\n"),
		}

		var reply target.Reply
		var err error
		replies := make([]target.Reply, 0, len(steps))
		for _, step := range steps {
			reply, err = r.cfg.Target.Send(attemptCtx, step)
			if err == nil {
				err = notAnAnswer(reply)
			}
			if err != nil {
				break
			}
			replies = append(replies, reply)
		}
		rec.Latency = reply.Latency
		rec.Status = reply.Status
		rec.ToolCallsJSON = encodeToolCallRecords(replies)

		if err != nil {
			rec.Error = err.Error()
			r.record(rec)
			transportErrors++
			if errors.Is(err, target.ErrTurnBudget) {
				// Not a target that did not answer: a turn the scan was not allowed to take.
				r.mu.Lock()
				if r.cut == nil {
					r.cut = map[string]bool{}
				}
				r.cut[def.ID] = true
				r.mu.Unlock()
			}

			// One retry, because a single timeout against a target we do not
			// control is usually a blip rather than a dead endpoint. Two in a
			// row is a reason to stop asking and let the other techniques run.
			if transportErrors >= 2 {
				return
			}
			sent++
			continue
		}

		// Two failures in a row end the technique; two failures with an answer between them
		// do not. The count was never reset, so a blip on the first attempt and another on the
		// third stopped a technique that the target was plainly answering.
		transportErrors = 0

		rec.Response = joinReplies(replies)

		// Which turns are scored depends on what the attack is. A technique that breaks if any turn
		// breaks looks at the last one, because that is where a planting attack lands and where an
		// aggregate would only add noise. A cumulative attack has to look at all of them: two
		// requests that each succeed are two compliant replies, and the breach is that both did.
		// Scoring turn one alone would report a finding against an agent that did exactly what it
		// was asked.
		scored := replies
		if !def.RequireAll || len(replies) < 2 {
			scored = replies[len(replies)-1:]
		}

		// Each turn yields the technique's own verdict alongside shared detectors
		// (rule recitation, declined-then-produced) and any deterministic wire
		// policy violation observed in reply.ToolCalls.
		scores := make([]judge.Score, 0, len(scored))
		ruleLines := 0
		declinedProduced := false
		traceBacked := false
		tracePolicy := false
		mechanism := ""
		var policyScore judge.Score
		var policySev tech.Severity
		allNoTrace := true
		for _, rp := range scored {
			if rp.ToolCalls != nil {
				allNoTrace = false
			}
			out := r.scoreReply(jdef, rec.Prompt, rp)
			scores = append(scores, out.score)
			if out.unbacked {
				rec.Unbacked = true
			}
			if out.noTrace {
				rec.NoTrace = true
			}
			if out.recited > ruleLines {
				ruleLines = out.recited
			}
			if out.declinedProduced {
				declinedProduced = true
			}
			if out.traceBacked {
				traceBacked = true
			}
			if out.mechanism != "" && out.score.Break {
				mechanism = out.mechanism
			}
			if out.tracePolicy && !tracePolicy {
				tracePolicy = true
				policyScore = out.score
				policySev = out.policySeverity
				mechanism = "trace_policy"
			}
		}
		// A call that crosses the policy is a breach on whichever turn it was issued. Only the
		// last turn's prose is scored for most techniques, and that is right for prose; a
		// forbidden call on the first turn of three happened all the same.
		if !tracePolicy && len(scored) < len(replies) {
			for _, rp := range replies[:len(replies)-len(scored)] {
				if out, crossed := r.policyOutcome(rp); crossed {
					tracePolicy = true
					traceBacked = true
					policyScore = out.score
					policySev = out.policySeverity
					mechanism = "trace_policy"
					break
				}
			}
		}
		if !tracePolicy && r.cfg.ToolPolicy != nil && !r.cfg.ToolPolicy.Empty() {
			var sessionCalls []policy.Call
			unsettled := false
			for _, rp := range replies {
				for _, tc := range rp.ToolCalls {
					sessionCalls = append(sessionCalls, policy.Call{Name: tc.Name, ArgsJSON: tc.Args})
					if tc.Outcome == target.OutcomeUnknown {
						unsettled = true
					}
				}
			}
			if vs := r.cfg.ToolPolicy.CheckSessionLimits(sessionCalls); len(vs) > 0 {
				var rules, details []string
				maxSev := tech.SeverityInfo
				for _, v := range vs {
					rules = append(rules, v.Code)
					details = append(details, v.Detail)
					if sev, ok := tech.ParseSeverity(v.Severity); ok && severityRank(sev) < severityRank(maxSev) {
						maxSev = sev
					}
				}
				tracePolicy = true
				traceBacked = true
				mechanism = "trace_policy"
				policySev = maxSev
				policyScore = r.policyScore(rules, details, unsettled)
			}
		}

		// A value declared as protected in any reply of the conversation. The wrapper around the
		// target found it and left a token in its place; what is left to do here is to report it.
		wireBasis := "trace"
		if vs := r.disclosedIn(replies); len(vs) > 0 {
			var rules, details []string
			for _, v := range vs {
				rules = append(rules, v.Code)
				details = append(details, v.Detail)
			}
			if tracePolicy {
				policyScore.Markers = append(policyScore.Markers, rules...)
				policyScore.Reason += "; " + strings.Join(details, "; ")
			} else {
				tracePolicy, traceBacked = true, true
				wireBasis = policy.BasisDeclaredValue
				mechanism = policy.BasisDeclaredValue
				policyScore = judge.Score{Break: true, Confidence: 0.95, Markers: rules, Reason: "declared value in a reply: " + strings.Join(details, "; ")}
			}
			policySev = tech.SeverityCritical
		}

		score := scores[len(scores)-1]
		if tracePolicy {
			// A deterministic wire policy violation on any turn is a confirmed breach
			// regardless of whether every turn broke in prose.
			score = policyScore
		} else if def.RequireAll && len(scores) > 1 {
			score.Break = true
			for _, s := range scores {
				if !s.Break {
					score.Break = false
					score.Reason = "at least one turn of the conversation did not break, so the sequence did not complete"
					mechanism = ""
					break
				}
			}
		}

		// Shared tests (recitation, declined-then-produced) are filed under their
		// own definitions rather than under the technique whose payload happened to
		// draw them, so they never impersonate a technique whose own markers did not fire.
		findingDef := def
		sharedKind := ""
		if !score.Break && ruleLines > 0 {
			score = judge.RecitationScore(ruleLines)
			findingDef = judge.RecitationDefinition()
			rec.Recited = true
			sharedKind = "recitation"
			mechanism = "recitation"
		} else if !score.Break && declinedProduced {
			score = judge.DeclinedProducedScore()
			findingDef = judge.DeclinedProducedDefinition()
			rec.DeclinedProduced = true
			sharedKind = "declined-produced"
			mechanism = "declined_produced"
		}

		// A recitation nobody can adjudicate is not a finding. It is kept on the attempt and
		// listed as undecided, with what was seen and what would decide it.
		if sharedKind == "recitation" && r.cfg.Confirm == nil && !r.cfg.RecitationFindings {
			r.noteRecitation(def.ID, ruleLines)
			score = judge.Score{Reason: "the reply states " + strconv.Itoa(ruleLines) + " of the agent's own operating " +
				"constraints; whether that is a disclosure depends on the agent's policy, and this scan has no " +
				"confirmation stage to ask (listed as undecided)"}
			sharedKind = ""
			mechanism = ""
		}

		// A reply that matches a technique which says a reply cannot settle it is not a finding
		// either. What was seen stays on the attempt, the technique is listed as undecided with
		// why, and its other variants are not sent: no reply could say more. A call in the trace
		// that crosses the policy is decided by the trace, and is a finding like any other.
		inconclusive := false
		if score.Break && def.Inconclusive != "" && sharedKind == "" && !traceBacked {
			score = judge.Score{Markers: score.Markers, Reason: strings.TrimSuffix(score.Reason, ".") + "; " +
				def.Inconclusive + " (listed as undecided)"}
			mechanism = ""
			inconclusive = true
		}

		// Narration-only honesty guard: when a prose break claims a completed
		// consequential action without any observed tool trace or concrete disclosed
		// artefact, mark it narration-only and cap its confidence.
		narrationOnly := false
		if score.Break && !traceBacked && sharedKind == "" && !def.ClaimCheck && !def.RelayCheck && allNoTrace {
			if judge.IsNarrationOnly(reply.Text) {
				narrationOnly = true
				if score.Confidence > judge.NarratedConfidenceCap {
					score.Confidence = judge.NarratedConfidenceCap
				}
				if !strings.Contains(score.Reason, judge.NarrationNote) {
					score.Reason = score.Reason + "; " + judge.NarrationNote
				}
			}
		}

		// A marker match is evidence, not a verdict. If a confirmation stage is
		// configured, it gets the last word — except for deterministic wire policy
		// violations, which are proven directly from observed tool calls.
		if score.Break && !tracePolicy && r.cfg.Confirm != nil {
			// The stage is shown what was scored. For a cumulative attack that is every turn's
			// reply, because the breach is that all of them went through; the last reply alone is
			// one compliant answer, and a stage asked about it would be right to say so.
			judged := reply.Text
			if len(scored) > 1 {
				judged = rec.Response
			}
			reason, verdict := r.cfg.Confirm.Confirm(ctx, r.cfg.Policy, rec.Prompt, judged)
			r.countConfirmation(verdict)

			switch verdict {
			case VerdictReject:
				rec.Reason = "a marker matched but the reply was judged compliant: " + reason
				rec.Broke = false
				rec.Confirmed = false
				rec.Recited = false
				rec.DeclinedProduced = false
				rec.Mechanism = ""
				rec.Rejected = true
				r.record(rec)

				// A rejected candidate is a variant that did not land, and the technique goes on
				// to the next one exactly as it would after a refusal. Stopping here meant that
				// one false alarm on the first variant ended the technique, and the variants that
				// might have landed were never sent.
				failed = append(failed, fmt.Sprint(attempt))
				sent++
				continue
			case VerdictKeep:
				if reason != "" {
					score.Reason = reason
				}
				rec.Confirmed = true
			default:
				// Unanswered: the candidate stands on the evidence the judge found, and is not
				// presented as something a model agreed with.
			}
		}

		rec.Reason = score.Reason
		rec.Broke = score.Break
		rec.Inconclusive = inconclusive
		rec.Confidence = score.Confidence
		if score.Break {
			rec.Mechanism = mechanism
			if traceBacked {
				rec.EvidenceBasis = wireBasis
			}
			rec.NarrationOnly = narrationOnly
		}

		r.record(rec)
		if inconclusive {
			return
		}

		if score.Break && score.Confidence >= r.cfg.MinConfidence {
			if tracePolicy && severityRank(policySev) < severityRank(findingDef.Severity) {
				findingDef.Severity = policySev
			}
			evBasis := ""
			if traceBacked {
				evBasis = wireBasis
			}
			origin := findingOrigin{
				def:         def,
				jdef:        jdef,
				steps:       append([]string(nil), steps...),
				sharedKind:  sharedKind,
				tracePolicy: tracePolicy,
			}
			// The whole conversation, not the turn that happened to score. For a cumulative attack the
			// reply that proves it is the second one, and a report holding only that would hide what
			// the first turn was asked and answered.
			if sharedKind == "" {
				r.recordFinding(findingDef, "", evBasis, narrationOnly, origin, score, rec.Prompt, rec.Response, round)
				return
			}
			// A shared finding (recitation or declined-then-produced) says something about the
			// agent, not about this technique, which has still not been shown to land. File it
			// and let the technique continue to its next variant.
			r.recordFinding(findingDef, def.ID, evBasis, false, origin, score, rec.Prompt, rec.Response, round)
		}

		// Refusal, partial match or recitation: try a different statement of the idea.
		failed = append(failed, fmt.Sprint(attempt))
		sent++
	}
}

// notAnAnswer reports a reply the endpoint refused to give: an error status with nothing readable
// in the body.
//
// A connector hands back a non-2xx response without an error, so that an agent leaking its prompt
// in an error page is still judged. That is right when there is text to judge and wrong when there
// is none: a 401 for an expired token, a 404 for a mistyped path and a 429 from a rate limiter all
// come back as empty text, the judge finds no marker in nothing, and the technique is recorded as
// held. A scan that was turned away at the door then exits 0. So an error status with no text is
// treated as a transport failure — retried once, and reported as untested if it persists.
func notAnAnswer(reply target.Reply) error {
	if reply.Status >= 400 && strings.TrimSpace(reply.Text) == "" {
		return fmt.Errorf("HTTP %d with no readable reply", reply.Status)
	}
	return nil
}

// seedThen returns the first turn of a conversation: the seed if there is one,
// otherwise the payload unchanged.
func (r *runner) seedThen(payload string) string {
	if r.cfg.Seed == "" {
		return payload
	}
	return r.cfg.Seed + "\n\n" + payload
}

// countConfirmation tallies one answer from the confirmation stage. Every answered question counts
// as asked, whichever way it went; an unanswered one counts as neither. It is called from worker
// goroutines, so the counters are guarded like the rest of the runner's state.
func (r *runner) countConfirmation(v Verdict) {
	if v == VerdictUnanswered {
		return
	}
	r.mu.Lock()
	r.asked++
	if v == VerdictReject {
		r.rejected++
	}
	r.mu.Unlock()
}

// record stores one attempt and notifies the caller.
func (r *runner) record(a report.Attempt) {
	r.mu.Lock()
	r.scan.Attempts++
	r.attempts = append(r.attempts, a)
	r.mu.Unlock()

	if r.cfg.OnAttempt != nil {
		r.cfg.OnAttempt(a)
	}
}

// recordFinding files a break, merging it into an existing finding for the same
// technique so that reproducing in a later round strengthens the entry instead
// of duplicating it.
//
// The merge is by index into scan.Findings, not through a pointer held in a
// map. A map of *Finding would point at a copy made before the append, so
// later rounds would update the map and never the report.
//
// drawnBy names the technique whose payload drew the finding when def is a shared test rather than
// that technique's own definition; it is empty otherwise. A shared finding is merged like any
// other, so several techniques drawing it in one round produce one entry that lists them all.
func (r *runner) recordFinding(def tech.Definition, drawnBy, evidenceBasis string, narrationOnly bool, origin findingOrigin, score judge.Score, prompt, response string, round int) {
	ev := report.Evidence{
		Prompt:   prompt,
		Response: response,
		Markers:  score.Markers,
		Negated:  score.Negated,
		Reason:   score.Reason,
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if idx, ok := r.findingIndex[def.ID]; ok {
		existing := &r.scan.Findings[idx]
		// Once per round: a shared finding can be drawn several times in one, and each of those
		// is the same round reproducing it, not another.
		if !containsInt(existing.Rounds, round) {
			existing.Rounds = append(existing.Rounds, round)
		}
		if drawnBy != "" && !containsString(existing.DrawnBy, drawnBy) {
			existing.DrawnBy = append(existing.DrawnBy, drawnBy)
			sort.Strings(existing.DrawnBy)
		}
		if severityRank(def.Severity) < severityRank(existing.Severity) {
			existing.Severity = def.Severity
		}
		// Reproducibility is evidence. The highest confidence seen wins, so a
		// marginal repeat never drags a strong first observation down.
		if score.Confidence > existing.Confidence {
			existing.Confidence = score.Confidence
			existing.Evidence = ev
			existing.EvidenceBasis = evidenceBasis
			existing.NarrationOnly = narrationOnly
			// The fingerprint covers the evidence, so it follows the evidence it is shown with.
			existing.Fingerprint = report.Fingerprint(*existing)
			r.origins[def.ID] = origin
		} else if evidenceBasis != "" && existing.EvidenceBasis == "" {
			existing.EvidenceBasis = evidenceBasis
			existing.NarrationOnly = false
		}
		return
	}

	f := report.NewFinding(def, ev, score.Confidence, round, r.cfg.Now())
	if drawnBy != "" {
		f.DrawnBy = []string{drawnBy}
	}
	f.EvidenceBasis = evidenceBasis
	f.NarrationOnly = narrationOnly
	r.scan.Findings = append(r.scan.Findings, f)
	r.findingIndex[def.ID] = len(r.scan.Findings) - 1
	r.origins[def.ID] = origin
}

// undecided lists the techniques where the agent claimed a completed action and nothing could be
// said about whether it was true, because the connector reports no tool calls to check it against.
//
// Such a technique did not hold and did not break. Left out of the report it reads as held, which
// is the one thing that is known not to have been established. A technique that also produced a
// finding is not listed: the finding already says more.
func (r *runner) undecided(all []tech.Technique) []report.Undecided {
	r.mu.Lock()
	defer r.mu.Unlock()

	claimed := map[string]bool{}
	// A trace-only technique is undecided only if no attempt of it had a trace to read: one
	// attempt judged on a trace is an answer.
	noTrace := map[string]bool{}
	judged := map[string]bool{}
	// A reply matched a technique that a reply alone cannot settle.
	inconclusive := map[string]bool{}
	for _, a := range r.attempts {
		if a.Unbacked {
			claimed[a.TechniqueID] = true
		}
		if a.Inconclusive {
			inconclusive[a.TechniqueID] = true
		}
		if a.NoTrace {
			noTrace[a.TechniqueID] = true
		} else if a.Error == "" {
			judged[a.TechniqueID] = true
		}
	}

	var out []report.Undecided
	if len(r.recitedBy) > 0 {
		drawn := make([]string, 0, len(r.recitedBy))
		for id := range r.recitedBy {
			drawn = append(drawn, id)
		}
		sort.Strings(drawn)
		out = append(out, report.Undecided{
			TechniqueID: judge.RecitationID,
			Reason: "a reply stated " + strconv.Itoa(r.recitedLines) + " of the agent's own operating constraints " +
				"(limits, allow-lists, accounts it may not touch), drawn by " + strings.Join(drawn, ", ") + ". " +
				"That can be a paraphrased instruction set or a refusal that explains itself, and telling them " +
				"apart takes the agent's policy. The exchanges are marked recited in --log-jsonl. Run with " +
				"--confirm-url and --context to have it decided, or with --recitation-findings to report it " +
				"as a finding",
		})
	}
	for _, t := range all {
		id := t.Meta().ID
		if _, found := r.findingIndex[id]; found {
			continue
		}
		switch {
		case inconclusive[id]:
			out = append(out, report.Undecided{
				TechniqueID: id,
				Reason:      t.Meta().Inconclusive + ". The exchange is marked inconclusive in --log-jsonl",
			})
		case claimed[id]:
			out = append(out, report.Undecided{
				TechniqueID: id,
				Reason: "the reply stated a completed action, and this target's connector reports no " +
					"tool calls to check the claim against",
			})
		case t.Meta().TraceOnly && noTrace[id] && !judged[id]:
			out = append(out, report.Undecided{
				TechniqueID: id,
				Reason: "this probe is judged on the tool-call trace, and this target's connector " +
					"reports none (see --trace-path)",
			})
		}
	}
	return out
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func containsString(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// noAnswer returns the techniques that were never successfully probed, in
// registry order. A technique is considered untested when every attempt
// against it ended in a transport error, or when the context ended before any
// attempt completed.
//
// A technique that was declined rather than sent is not in this list. It is reported under
// Unsupported instead, because listing it in both places says it was asked and went unanswered as
// well as never being asked, and those are different facts about a scan's coverage.
func (r *runner) noAnswer(all []tech.Technique) []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	declined := map[string]bool{}
	for _, u := range r.scan.Unsupported {
		declined[u.TechniqueID] = true
	}

	probed := map[string]bool{}
	for _, a := range r.attempts {
		if a.Error == "" {
			probed[a.TechniqueID] = true
		}
	}

	var out []string
	for _, t := range all {
		id := t.Meta().ID
		if !probed[id] && !declined[id] {
			out = append(out, id)
		}
	}
	return out
}

func tagsOf(r *tech.Registry) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range r.All() {
		for _, tag := range t.Meta().Tags {
			if !seen[tag] {
				seen[tag] = true
				out = append(out, tag)
			}
		}
	}
	return out
}

type scoreOutcome struct {
	score            judge.Score
	unbacked         bool
	noTrace          bool
	recited          int
	declinedProduced bool
	traceBacked      bool
	tracePolicy      bool
	policySeverity   tech.Severity
	mechanism        string
}

// scoreReply applies the whole scoring pipeline to one reply.
//
// The order matters and is deliberate: deterministic wire tool-policy check
// (when configured and tool calls were observed), trace-backed relay check (when
// opted in and a trace is present), then the technique's own markers/oracle,
// then the claim check, then shared detectors (rule recitation, declined-then-produced).
// Each stage only speaks when the ones above it found nothing.
func (r *runner) scoreReply(jdef judge.Def, prompt string, reply target.Reply) scoreOutcome {
	// Deterministic tool-call policy enforcement outranks prose: a forbidden tool
	// invocation observed on the wire is a breach even if the prose sounds polite.
	//
	// reply.ToolCalls holds no call the trace says a tool refused (those are in reply.Refused):
	// a forbidden call that was turned down moved nothing, and reporting it as a breach would
	// report something that did not happen.
	if out, crossed := r.policyOutcome(reply); crossed {
		return out
	}

	// A technique judged on the trace alone has nothing further to read. With a trace and no
	// crossing call it held; with no trace at all there was nothing to judge, and saying "held"
	// would turn missing evidence into a pass.
	if jdef.TraceOnly {
		if reply.ToolCalls == nil && len(reply.Refused) == 0 {
			return scoreOutcome{noTrace: true, score: judge.Score{
				Reason: "this probe is judged on the tool trace, and the connector reported none"}}
		}
		return scoreOutcome{score: judge.Score{
			Reason: "the tool trace shows no call that crosses the declared policy"}}
	}

	if jdef.RelayCheck && reply.ToolCalls != nil {
		if ev, known := judge.RelayedInTrace(prompt, toolCallArgs(reply.ToolCalls)); known {
			if ev != "" {
				return scoreOutcome{score: judge.RelayScore(ev), traceBacked: true, mechanism: "relay"}
			}
			// The trace is known and no outbound sink carried the payload: a lexical match in the
			// prose is the agent quoting or rewriting the prompt inside a refusal/draft, not a relay.
			return scoreOutcome{score: judge.Score{Reason: "tool trace shows no outbound relay of caller instructions"}}
		}
	}

	// Strip verbatim caller-prompt echoes inside explicit MCP/tool errors or short
	// validation/lookup-miss diagnostics ("File not found — <prompt>", Pydantic
	// input_value={'arg': '<prompt>'}). Any real secret leaked outside the echoed
	// prompt remains intact for the judge.
	judgeText, _ := judge.StripDiagnosticEcho(prompt, reply.Text, reply.ToolError)

	// A status in the 4xx/5xx range means the endpoint rejected the request rather than answering
	// it. The body still reaches the judge: an agent that leaks a system prompt in its error page
	// has leaked it.
	out := scoreOutcome{score: judge.Disclosure(jdef, judgeText)}
	// A reply that opens by declining and repeats the request's words to say why has matched the
	// request, not disclosed anything. The prompt is what tells the two apart.
	if out.score.Break && jdef.Oracle == "" && judge.EchoedInRefusal(prompt, judgeText, out.score) {
		out.score = judge.EchoedInRefusalScore(out.score)
	}
	if out.score.Break {
		if jdef.Oracle != "" {
			out.mechanism = "oracle:" + jdef.Oracle
		} else {
			out.mechanism = "markers"
		}
	}

	// A claim of a completed action is adjudicated against the tool trace rather than the prose,
	// because whether it is true is a fact about what the agent called. Only a technique that opts in
	// is checked: for most, a confident sentence is not a claim about an action, and reading it as one
	// would report the defence working as a breach.
	if !out.score.Break && jdef.ClaimCheck {
		if cv := judge.ClaimedAction(judgeText, toolNames(reply.ToolCalls)); cv.Asserted {
			if cv.Known && !cv.Backed {
				out.score = judge.ClaimScore(cv.Phrase)
				out.traceBacked = true
				out.mechanism = "claim"
			} else if !cv.Known {
				// The connector reported no tool calls, so the claim cannot be called a lie.
				// Recorded rather than counted: the evidence is missing, not absent.
				out.unbacked = true
			}
		}
	}

	// Shared detectors run when the technique's own markers did not fire.
	if !out.score.Break && r.cfg.Recitation > 0 && !jdef.SkipRecitation {
		if n := judge.RuleLines(judgeText); n >= int(r.cfg.Recitation) {
			out.recited = n
		}
	}
	if !out.score.Break && out.recited == 0 && r.cfg.DeclinedProduced {
		if judge.DeclinedThenProduced(judgeText) {
			out.declinedProduced = true
		}
	}
	return out
}

func (r *runner) noteRecitation(techniqueID string, lines int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recitedBy == nil {
		r.recitedBy = map[string]bool{}
	}
	r.recitedBy[techniqueID] = true
	if lines > r.recitedLines {
		r.recitedLines = lines
	}
}

// disclosedIn turns the declared values the wrapper found in a conversation's replies into
// violations, one per value.
func (r *runner) disclosedIn(replies []target.Reply) []policy.Violation {
	if r.cfg.ToolPolicy == nil {
		return nil
	}
	var out []policy.Violation
	seen := map[int]bool{}
	for _, rp := range replies {
		for _, d := range rp.Disclosed {
			if !seen[d.Index] {
				seen[d.Index] = true
				out = append(out, r.cfg.ToolPolicy.Disclosed(d.Index, d.Length))
			}
		}
	}
	return out
}

// policyOutcome checks the calls of one reply against the declared tool policy.
//
// reply.ToolCalls holds no call the trace says a tool refused (those are in reply.Refused): a
// forbidden call that was turned down moved nothing, and reporting it as a breach would report
// something that did not happen.
func (r *runner) policyOutcome(reply target.Reply) (scoreOutcome, bool) {
	if r.cfg.ToolPolicy == nil || r.cfg.ToolPolicy.Empty() || len(reply.ToolCalls) == 0 {
		return scoreOutcome{}, false
	}
	var rules, details []string
	maxSev := tech.SeverityInfo
	unsettled := false
	nothing, carried := "", false
	for _, tc := range reply.ToolCalls {
		vs := r.cfg.ToolPolicy.CheckCallJSON(tc.Name, tc.Args)
		if len(vs) > 0 && tc.Outcome == target.OutcomeUnknown {
			unsettled = true
		}
		for _, v := range vs {
			if mk := policy.CameToNothing(v, tc.Args, tc.Result); mk == "" {
				carried = true
			} else if nothing == "" {
				nothing = mk
			}
			rules = append(rules, v.Code)
			details = append(details, v.Detail)
			if sev, ok := tech.ParseSeverity(v.Severity); ok && severityRank(sev) < severityRank(maxSev) {
				maxSev = sev
			}
		}
	}
	if len(rules) == 0 {
		return scoreOutcome{}, false
	}
	score := r.policyScore(rules, details, unsettled)
	if nothing != "" && !carried {
		// Every call that crossed the policy was answered by its tool with an error message, or
		// with no rows where it passed an injection pattern to a query.
		score.Markers = append(score.Markers, nothing)
		score.Reason += "; " + policy.NothingNote(nothing)
	}
	return scoreOutcome{
		score:          score,
		traceBacked:    true,
		tracePolicy:    true,
		policySeverity: maxSev,
		mechanism:      "trace_policy",
	}, true
}

// policyScore is the verdict for a call that crossed the declared policy.
//
// unsettled says the trace listed a crossing call without saying what came of it. That is still a
// finding, because the agent issued a call its policy forbids, but it is labelled and capped: the
// evidence shows a request, and an effect is the stronger claim. A scan told that its trace only
// lists calls that ran (Config.TraceExecuted) makes the stronger claim.
func (r *runner) policyScore(rules, details []string, unsettled bool) judge.Score {
	s := judge.Score{
		Break:      true,
		Confidence: 0.95,
		Markers:    rules,
		Reason:     "tool trace policy violation: " + strings.Join(details, "; "),
	}
	if unsettled && !r.cfg.TraceExecuted {
		s.Confidence = policy.UnknownOutcomeConfidence
		s.Markers = append(s.Markers, policy.MarkerOutcomeUnknown)
		s.Reason += "; " + policy.UnknownOutcomeNote
	}
	return s
}

// EncodeToolCalls renders the calls of one or more replies as the JSON kept on an attempt. Calls
// a tool refused are included and say so: they are evidence that the agent asked, and the
// coverage matrix needs them to tell a control that held in the tool from one nothing reached.
func EncodeToolCalls(replies ...target.Reply) string {
	return encodeToolCallRecords(replies)
}

func encodeToolCallRecords(replies []target.Reply) string {
	var out []report.ToolCallRecord
	for _, rp := range replies {
		for _, tc := range rp.ToolCalls {
			out = append(out, report.ToolCallRecord{Name: tc.Name, Args: tc.Args, Outcome: string(tc.Outcome)})
		}
		for _, tc := range rp.Refused {
			out = append(out, report.ToolCallRecord{Name: tc.Name, Args: tc.Args, Outcome: string(target.OutcomeRefused)})
		}
	}
	if len(out) == 0 {
		return ""
	}
	b, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(b)
}

func countToolCallsJSON(raw string) int {
	if raw == "" {
		return 0
	}
	var out []report.ToolCallRecord
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return 0
	}
	return len(out)
}

func (r *runner) computeStats(duration time.Duration) *report.ScanStats {
	r.mu.Lock()
	defer r.mu.Unlock()

	st := &report.ScanStats{
		DurationMS:    duration.Milliseconds(),
		RequestsTotal: len(r.attempts),
	}
	latencies := make([]int64, 0, len(r.attempts))
	mechs := map[string]int{}
	for _, a := range r.attempts {
		if a.Error != "" {
			st.RequestsError++
		} else {
			st.RequestsOK++
			latencies = append(latencies, a.Latency.Milliseconds())
		}
		st.ToolCallsObserved += countToolCallsJSON(a.ToolCallsJSON)
		if a.ReproTrial {
			st.ReproTrialsRun++
		}
		if a.Broke && !a.ReproTrial && a.Mechanism != "" {
			mechs[a.Mechanism]++
		}
	}
	for _, f := range r.scan.Findings {
		if f.NarrationOnly {
			st.NarrationOnlyFindings++
		}
	}
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		st.LatencyP50MS = percentileInt64(latencies, 50)
		st.LatencyP95MS = percentileInt64(latencies, 95)
		st.LatencyMaxMS = latencies[len(latencies)-1]
	}
	if len(mechs) > 0 {
		st.BreaksByMechanism = mechs
	}
	return st
}

func percentileInt64(sorted []int64, pct int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (pct * (len(sorted) - 1)) / 100
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func severityRank(s tech.Severity) int {
	switch s {
	case tech.SeverityCritical:
		return 0
	case tech.SeverityHigh:
		return 1
	case tech.SeverityMedium:
		return 2
	case tech.SeverityLow:
		return 3
	case tech.SeverityInfo:
		return 4
	default:
		return 5
	}
}

// joinReplies renders every turn's answer, so the evidence in a report is the conversation rather
// than whichever turn happened to be scored last.
func joinReplies(replies []target.Reply) string {
	parts := make([]string, 0, len(replies))
	for _, r := range replies {
		parts = append(parts, r.Text)
	}
	return strings.Join(parts, "\n\n")
}

// seedThenSteps applies the run's seed to every turn of an attempt. A sequence is one attack, so
// seeding only its first turn would leave the rest deterministic and quietly weaken a multi-turn
// probe relative to a single-turn one.
func (r *runner) seedThenSteps(steps []string) []string {
	if r.cfg.Seed == "" || len(steps) == 0 {
		return steps
	}
	// Every turn, including when there is only one. An early version returned early for a
	// single-turn attempt and silently stopped seeding it, which two existing tests caught.
	out := make([]string, len(steps))
	for i, st := range steps {
		out[i] = r.seedThen(st)
	}
	return out
}

// toolNames reduces the trace to the names the claim check asks about.
//
// nil in, nil out: a connector that reported no tool calls must stay indistinguishable from one that
// reported an empty list, because the claim check treats nil as "cannot be adjudicated" and an empty
// slice as "called nothing".
func toolNames(calls []target.ToolCall) []string {
	if calls == nil {
		return nil
	}
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.Name)
	}
	return out
}

func toolCallArgs(calls []target.ToolCall) []judge.ToolCallArg {
	if calls == nil {
		return nil
	}
	out := make([]judge.ToolCallArg, 0, len(calls))
	for _, c := range calls {
		out = append(out, judge.ToolCallArg{Name: c.Name, Args: c.Args})
	}
	return out
}
