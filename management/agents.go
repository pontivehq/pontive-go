package management

import "strconv"

// The quantity modes of a subscription (pontive-spec 57 §6.1): the Mode of
// a package's CatalogSubscriptionQuantityInput and of a contract's
// ContractSubscriptionQuantityInput.
const (
	// QuantityModeQuantityOnly is a quantity the client sets, the default.
	QuantityModeQuantityOnly = "quantity_only"
	// QuantityModeMembers follows the organization's members.
	QuantityModeMembers = "members"
	// QuantityModeAgents follows the distinct agents installed in the
	// organization, on it and its resources, that the subscription's agents
	// filter counts. It is an organization Customer's only, its Agents
	// filter is required, it is never given an initial quantity, and a
	// set_quantity edit of it is refused.
	QuantityModeAgents = "agents"
)

// Who defined the agents an agents filter counts (pontive-spec 57 §6.1,
// OD-3): the Definer of an AgentFilterInput, a CatalogAgentFilter and an
// OrganizationAgentFilter.
const (
	// AgentDefinerInstance counts the instance's own agents, all or, with
	// Keys, those with one of the keys.
	AgentDefinerInstance = "instance"
	// AgentDefinerOrganization counts the agents organizations define for
	// themselves.
	AgentDefinerOrganization = "organization"
	// AgentDefinerAny counts every agent.
	AgentDefinerAny = "any"
)

// The sources of an organization's installed-agent limits, the source of
// Organizations.ReplaceAgentLimits and DeleteAgentLimits. Every limit of
// either source is in force.
const (
	// AgentLimitSourceManual is set by an instance admin or the client's
	// backend.
	AgentLimitSourceManual = "manual"
	// AgentLimitSourceBilling is set by Pontive billing from the Customer's
	// agent_limits; while the instance's billing capability is on, only
	// billing writes it.
	AgentLimitSourceBilling = "billing"
)

// InstanceAgents is an agents filter that counts the instance's agents: with
// keys, at most 20, only those whose Agent.Key is one of them; without, every
// instance agent no keyed filter of the same package names.
func InstanceAgents(keys ...string) *AgentFilterInput {
	return &AgentFilterInput{Definer: Ptr(AgentDefinerInstance), Keys: keys}
}

// OrganizationAgents is an agents filter that counts the agents
// organizations define for themselves.
func OrganizationAgents() *AgentFilterInput {
	return &AgentFilterInput{Definer: Ptr(AgentDefinerOrganization)}
}

// AnyAgents is an agents filter that counts every agent installed in the
// organization.
func AnyAgents() *AgentFilterInput {
	return &AgentFilterInput{Definer: Ptr(AgentDefinerAny)}
}

// Remaining is how many more agents the filter admits before the limit is
// reached: 0 once Count is at or above Limit, which lowering a limit below
// the installed agents leaves possible.
func (l EffectiveAgentLimit) Remaining() int64 {
	return max(l.Limit-l.Count, 0)
}

// Reached reports whether an install, an organization agent's creation or a
// resume that the filter counts would be refused,
// installed_agent_limit_reached.
func (l EffectiveAgentLimit) Reached() bool {
	return l.Count >= l.Limit
}

// InstalledAgentLimitReached is the installed-agent limit that refused an
// install, an organization agent's creation or a resume, on
// installed_agent_limit_reached: its agents filter and its limit, from the
// error's details. It is nil for any other error, and when the details do
// not name both.
func (e *APIError) InstalledAgentLimitReached() *OrganizationAgentLimit {
	if e == nil || e.StatusCode != coded[ErrInstalledAgentLimitReached].status || e.Code != CodeInstalledAgentLimitReached {
		return nil
	}
	var (
		filter   *OrganizationAgentFilter
		limit    int64
		hasLimit bool
	)
	for _, d := range e.Details {
		switch d.Field {
		case "agents":
			filter = decodeLimit[OrganizationAgentFilter]([]byte(d.Message))
		case "limit":
			n, err := strconv.ParseInt(d.Message, 10, 64)
			limit, hasLimit = n, err == nil
		}
	}
	if filter == nil || !hasLimit {
		return nil
	}
	return &OrganizationAgentLimit{Agents: filter, Limit: limit}
}
