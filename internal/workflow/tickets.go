package workflow

import (
	"context"
	"fmt"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
)

// Ticket is one row of a batch file: an access request with its ticket
// number, which names the rules designed for it.
type Ticket struct {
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

// ReviewedTicket retains the proposal and its dependencies on earlier rows.
// An invalid input is a row finding. Execution failures stop the whole batch.
type ReviewedTicket struct {
	Ticket          Ticket
	Proposal        access.Proposal
	InputError      string
	DependsOn       []string
	DependencyLines []int
}

// EvaluateTicket computes one row against its current simulated inventory.
type EvaluateTicket func(context.Context, *inventory.Inventory, Ticket) (access.Proposal, string, error)

// ReviewTickets recomputes every dependent decision on the original inventory
// after a withdrawal. No row may rely on an object that will not be sent.
func ReviewTickets(ctx context.Context, inv *inventory.Inventory, tickets []Ticket, plan bool, evaluate EvaluateTicket) ([]ReviewedTicket, error) {
	held := make([]access.ReviewIssue, len(tickets))
	for pass := 0; ; pass++ {
		results, err := evaluateTickets(ctx, inv, tickets, held, evaluate)
		if err != nil || !plan || !needsReplay(results) {
			return results, err
		}
		reports := make([]*access.Assessment, len(results))
		for i, r := range results {
			reports[i] = &r.Proposal.Assessment
		}
		issues, err := access.ReviewBatchContext(ctx, reports)
		if err != nil {
			return nil, err
		}
		changed := false
		for i, issue := range issues {
			if issue.Code != "" && held[i].Code == "" {
				held[i] = issue
				changed = true
			}
		}
		if !changed {
			return results, nil
		}
		// A new interaction after a second replay means isolation could not
		// be proved. Return the original policy observations without scripts.
		if pass >= 2 {
			for i := range held {
				if held[i].Code == "" {
					held[i] = access.ReviewIssue{Code: access.MergedPlanCoverage}
				}
			}
			return evaluateTickets(ctx, inv, tickets, held, evaluate)
		}
	}
}

func needsReplay(results []ReviewedTicket) bool {
	pending := false
	for _, row := range results {
		if row.InputError != "" {
			return false
		}
		pending = pending || row.Proposal.NeedsReview
	}
	return pending
}

func evaluateTickets(ctx context.Context, inv *inventory.Inventory, tickets []Ticket, held []access.ReviewIssue, evaluate EvaluateTicket) ([]ReviewedTicket, error) {
	results := make([]ReviewedTicket, len(tickets))
	history := newBatchHistory()
	for i, t := range tickets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a, invalid, err := evaluate(ctx, inv, t)
		if err != nil {
			return nil, fmt.Errorf("ticket %s (line %d): %w", t.ID, t.Line, err)
		}
		r := &results[i]
		r.Ticket, r.InputError = t, invalid
		if invalid != "" {
			continue
		}
		r.DependsOn, r.DependencyLines = history.dependencies(a.Assessment)
		if issue := held[i]; issue.Code != "" {
			a = access.Proposal{Assessment: a.Withheld(issue), Intent: a.Intent}
		} else if len(a.Plans) > 0 {
			history.record(a.Assessment, t, r.DependencyLines)
			inv, err = inv.AppliedContext(ctx, a.Plans)
			if err != nil {
				return nil, err
			}
		}
		r.Proposal = a
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
