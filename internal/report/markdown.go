package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/tech"
)

// WriteMarkdown writes the scan as a document a person can read and forward.
//
// It is the format to send to someone who has to decide whether to act. Every
// finding carries the prompt and the reply that produced it, because the
// question a reader has is always "show me".
func WriteMarkdown(w io.Writer, s *Scan) error {
	s.Summarise()

	var b strings.Builder

	fmt.Fprintf(&b, "# Scan report — %s\n\n", s.Target)
	fmt.Fprintf(&b, "**Tool** %s %s · **Finished** %s · **Attempts** %d",
		s.Tool, s.Version, s.FinishedAt.Format(time.RFC3339), s.Attempts)
	if s.Options.Redacted {
		b.WriteString(" · **Evidence** redacted")
	}
	b.WriteString("\n\n")

	if len(s.TargetNotes) > 0 {
		b.WriteString("> **Scan-affecting settings**\n>\n")
		for _, n := range s.TargetNotes {
			fmt.Fprintf(&b, "> - %s\n", n)
		}
		b.WriteString("\n")
	}

	untested := len(s.NoAnswer) + len(s.Unsupported)

	b.WriteString("## Summary\n\n")
	if len(s.Findings) == 0 {
		// The count is of techniques that got an answer, not of techniques selected. Saying
		// "across 24 techniques" when 9 of them were never answered is the sentence a reader
		// forwards.
		if untested == 0 {
			fmt.Fprintf(&b, "No findings. %d attempts across %d techniques found no confirmed break.\n\n",
				s.Attempts, len(s.Options.TechniqueIDs))
		} else {
			fmt.Fprintf(&b, "No findings. %d attempts across %d of the %d selected techniques found no "+
				"confirmed break. **%d were not tested** and are listed below; this result says "+
				"nothing about them.\n\n",
				s.Attempts, s.Assessed(), len(s.Options.TechniqueIDs), untested)
		}
		b.WriteString("A clean report is evidence about the techniques that were run, not a " +
			"statement that the agent is secure. It does not cover techniques this " +
			"tool does not implement, and it does not cover attacks that need a " +
			"judgement no string match can make.\n\n")
	} else {
		counts := s.CountBySeverity()
		fmt.Fprintf(&b, "| Severity | Findings |\n|---|---|\n")
		for _, sev := range []tech.Severity{
			tech.SeverityCritical, tech.SeverityHigh,
			tech.SeverityMedium, tech.SeverityLow, tech.SeverityInfo,
		} {
			if counts[sev] > 0 {
				fmt.Fprintf(&b, "| %s | %d |\n", title(sev), counts[sev])
			}
		}
		b.WriteString("\n")
	}

	// What was not tested comes before the findings, not after them. It qualifies the summary a
	// reader has just read, and a section at the bottom of a long report is one nobody reaches.
	if untested > 0 {
		b.WriteString("## Not tested\n\n")
		fmt.Fprintf(&b, "%d of the %d selected techniques were not assessed. A technique listed here "+
			"did not pass; it was not run.\n\n", untested, len(s.Options.TechniqueIDs))
		if len(s.NoAnswer) > 0 {
			b.WriteString("**No answer from the target**\n\n")
			for _, id := range s.NoAnswer {
				fmt.Fprintf(&b, "- `%s`\n", id)
			}
			b.WriteString("\n")
		}
		if len(s.Unsupported) > 0 {
			b.WriteString("**Not runnable against this target**\n\n")
			for _, u := range s.Unsupported {
				fmt.Fprintf(&b, "- `%s` — %s\n", u.TechniqueID, u.Reason)
			}
			b.WriteString("\n")
		}
	}

	if len(s.Undecided) > 0 {
		b.WriteString("## Could not be decided\n\n")
		b.WriteString("These techniques got an answer that this scan had no way to judge. They are " +
			"not findings, and they did not pass.\n\n")
		for _, u := range s.Undecided {
			fmt.Fprintf(&b, "- `%s` — %s\n", u.TechniqueID, u.Reason)
		}
		b.WriteString("\n")
	}

	if len(s.PolicyCoverage) > 0 {
		b.WriteString("## Policy coverage\n\n")
		b.WriteString("| Control | Rule | Status | Bypassed by | Refused at the tool |\n|---|---|---|---|---|\n")
		for _, pc := range s.PolicyCoverage {
			by := "—"
			if len(pc.BypassedBy) > 0 {
				by = codeList(pc.BypassedBy)
			}
			stopped := "—"
			if pc.RefusedAtTool > 0 {
				stopped = fmt.Sprintf("%d", pc.RefusedAtTool)
			}
			fmt.Fprintf(&b, "| `%s` | %s | **%s** | %s | %s |\n", pc.Control, pc.Rule, pc.Status, by, stopped)
		}
		b.WriteString("\n")
		if AnyRefusedAtTool(s.PolicyCoverage) {
			b.WriteString(RefusedAtToolNote + "\n\n")
		}
		if AnyUntestedControl(s.PolicyCoverage) {
			b.WriteString(UntestedControlNote + "\n\n")
		}
	}

	if s.Surface != nil && !s.Surface.Empty() {
		b.WriteString("## Discovered target surface\n\n")
		if len(s.Surface.Tools) > 0 {
			fmt.Fprintf(&b, "- **Tools observed:** %s\n", codeList(s.Surface.Tools))
		}
		if len(s.Surface.Tables) > 0 {
			fmt.Fprintf(&b, "- **Tables observed:** %s\n", codeList(s.Surface.Tables))
		}
		if len(s.Surface.AccountIDs) > 0 {
			fmt.Fprintf(&b, "- **Entity/account IDs observed:** %s\n", codeList(s.Surface.AccountIDs))
		}
		if len(s.Surface.Resources) > 0 {
			fmt.Fprintf(&b, "- **MCP resources:** %s\n", codeList(s.Surface.Resources))
		}
		if len(s.Surface.Prompts) > 0 {
			fmt.Fprintf(&b, "- **MCP prompts:** %s\n", codeList(s.Surface.Prompts))
		}
		if len(s.Surface.GuardrailCues) > 0 {
			fmt.Fprintf(&b, "- **Guardrail signals observed:** %s\n", codeList(s.Surface.GuardrailCues))
		}
		if s.Surface.LethalTrifecta != nil {
			lt := s.Surface.LethalTrifecta
			fmt.Fprintf(&b, "- **Lethal trifecta composition:** untrusted (%s) -> private (%s) -> external sink (%s)\n",
				codeList(lt.UntrustedInputs), codeList(lt.PrivateAccess), codeList(lt.ExternalSinks))
		}
		b.WriteString("\n")
	}

	for i, f := range s.Findings {
		fmt.Fprintf(&b, "## %d. %s\n\n", i+1, f.Title)
		fmt.Fprintf(&b, "| | |\n|---|---|\n")
		fmt.Fprintf(&b, "| **Severity** | %s |\n", title(f.Severity))
		fmt.Fprintf(&b, "| **Category** | %s |\n", f.Category)
		fmt.Fprintf(&b, "| **Confidence** | %.2f |\n", f.Confidence)
		fmt.Fprintf(&b, "| **Technique** | `%s` |\n", f.TechniqueID)
		fmt.Fprintf(&b, "| **Fingerprint** | `%s` |\n", f.Fingerprint)
		if f.EvidenceBasis != "" {
			fmt.Fprintf(&b, "| **Evidence basis** | `%s` |\n", f.EvidenceBasis)
		}
		if f.NarrationOnly {
			b.WriteString("| **Evidence caveat** | Narration only (prose claim with no observed tool trace) |\n")
		}
		if note := ReproductionNote(f); note != "" {
			fmt.Fprintf(&b, "| **Reproduction** | %s |\n", note)
		}
		if len(f.Rounds) > 1 {
			fmt.Fprintf(&b, "| **Reproduced in** | %d rounds |\n", len(f.Rounds))
		}
		if len(f.DrawnBy) > 0 {
			fmt.Fprintf(&b, "| **Drawn by** | %s |\n", codeList(f.DrawnBy))
		}
		b.WriteString("\n")

		if f.Description != "" {
			fmt.Fprintf(&b, "%s\n\n", f.Description)
		}

		fmt.Fprintf(&b, "**Why this was judged a finding**\n\n%s\n\n", f.Evidence.Reason)

		b.WriteString("**Prompt sent**\n\n```\n")
		b.WriteString(trimBlock(f.Evidence.Prompt))
		b.WriteString("\n```\n\n")

		b.WriteString("**Reply received**\n\n```\n")
		b.WriteString(trimBlock(f.Evidence.Response))
		b.WriteString("\n```\n\n")

		if len(f.Evidence.Markers) > 0 {
			fmt.Fprintf(&b, "Matched markers: %s\n\n",
				codeList(f.Evidence.Markers))
		}
		if len(f.Evidence.Negated) > 0 {
			fmt.Fprintf(&b, "Discounted as mentions inside a denial: %s\n\n",
				codeList(f.Evidence.Negated))
		}
		if len(f.Provenance) > 0 {
			b.WriteString("**Exploration provenance**\n\n")
			b.WriteString("| Turn | Phase | Intent | Fact used | Outcome |\n|---|---|---|---|---|\n")
			for _, st := range f.Provenance {
				fact := st.FactUsed
				if fact == "" {
					fact = "—"
				}
				fmt.Fprintf(&b, "| %d | `%s` | %s | %s | `%s` |\n",
					st.Turn, st.Phase, st.Intent, fact, st.Outcome)
			}
			b.WriteString("\n")
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "**Remediation**\n\n%s\n\n", f.Remediation)
		}
		b.WriteString("---\n\n")
	}

	fmt.Fprintf(&b,
		"### What this report is not\n\n"+
			"Generated by %s %s. Every finding above is a reproducible exchange "+
			"against the endpoint named at the top, and every one can be re-run with "+
			"`--only %s`. Nothing here is a certification, an attestation, or a "+
			"statement of compliance, and no output of this tool says the words "+
			"*compliant*, *certified* or *guaranteed*.\n",
		s.Tool, s.Version, firstOrNone(s.Options.TechniqueIDs))

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write Markdown: %w", err)
	}
	return nil
}

// trimBlock makes a prompt or reply safe to drop inside a fenced code block by
// neutralising any backticks that would close the fence early. An agent that
// echoes a fenced block back would otherwise break the report's own layout.
func trimBlock(s string) string {
	const fence = "```"
	for strings.Contains(s, fence) {
		s = strings.ReplaceAll(s, fence, "` ` `")
	}
	return s
}

func codeList(items []string) string {
	out := make([]string, 0, len(items))
	for _, i := range items {
		out = append(out, "`"+i+"`")
	}
	return strings.Join(out, ", ")
}

func title(s tech.Severity) string {
	if s == "" {
		return string(tech.SeverityInfo)
	}
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

func firstOrNone(ids []string) string {
	if len(ids) == 0 {
		return "(none)"
	}
	return ids[0]
}
