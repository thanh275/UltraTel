package m3flow

// PrivateMessageRows deliberately excludes Flags and history thread
// ownership. domainRun and RunConnectedChat guard those providers.
type PrivateMessageRows struct {
	Inbox    InboxRows
	Thread   ThreadSnapshot
	Clear    OpenClear
	Official OfficialRows
	History  HistoryRows
}

func (v *PrivateMessages) Rows() PrivateMessageRows {
	return PrivateMessageRows{
		Inbox:  InboxRows{Load: v.loadInbox, Resolve: v.resolveInbox, Stage: v.stageInbox},
		Thread: v.thread, Clear: v.openClear,
		Official: OfficialRows{Load: v.loadOfficial, Project: v.projectOfficial},
		History:  HistoryRows{Catalog: v.searchCatalog, Resolve: v.resolveHistory, Stage: v.stageHistory},
	}
}
