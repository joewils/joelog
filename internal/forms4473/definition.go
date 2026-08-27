package forms4473

type Question struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
}

type Definition struct {
	Version        string     `json:"version"`
	RevisionDate   string     `json:"revision_date"`
	ApprovalStatus string     `json:"approval_status"`
	SourceURL      string     `json:"source_url"`
	Questions      []Question `json:"eligibility_questions"`
}

var CurrentDefinition = Definition{
	Version:        "atf-4473-2023-08-unapproved-v1",
	RevisionDate:   "2023-08-01",
	ApprovalStatus: "draft",
	SourceURL:      "https://www.atf.gov/firearms/atf-form-4473-firearms-transaction-record-revisions",
	Questions: []Question{
		{ID: "21.a", Prompt: "Actual transferee or buyer"},
		{ID: "21.b", Prompt: "Acquisition for a prohibited person"},
		{ID: "21.c", Prompt: "Disposition in furtherance of a serious offense"},
		{ID: "21.d", Prompt: "Felony or other disqualifying conviction"},
		{ID: "21.e", Prompt: "Fugitive from justice"},
		{ID: "21.f", Prompt: "Unlawful user of or addiction to a controlled substance"},
		{ID: "21.g", Prompt: "Adjudication as mentally defective or commitment"},
		{ID: "21.h", Prompt: "Dishonorable discharge"},
		{ID: "21.i", Prompt: "Qualifying restraining order"},
		{ID: "21.j", Prompt: "Misdemeanor crime of domestic violence"},
		{ID: "21.k", Prompt: "Renunciation of United States citizenship"},
		{ID: "21.l", Prompt: "Unlawful immigration status"},
		{ID: "21.m", Prompt: "Admission under a nonimmigrant visa"},
		{ID: "21.n.1", Prompt: "Qualifying juvenile adjudication"},
		{ID: "21.n.2", Prompt: "Release from qualifying juvenile disposition"},
	},
}

const (
	TransfereeAttestation = "I certify that the recorded Section B answers are true, correct, and complete for this transaction."
	TransferorAttestation = "I certify that the transferor review, background-check record, and firearm information are complete for this transaction."
	CorrectionAttestation = "I certify that this correction is complete, preserves the prior certified record, and states its reason."
)
