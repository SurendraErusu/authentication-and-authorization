package com.surendra.oidc.domain;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import org.springframework.stereotype.Repository;

/** In-memory store. No database, on purpose — keeps the demo one command to run. */
@Repository
public class IssueStore {

	private final Map<String, Issue> issues = new ConcurrentHashMap<>();
	private final AtomicLong sequence = new AtomicLong();

	public IssueStore() {
		save(new Issue(null, "Login page returns 500 on Safari", "CLOSED"));
		save(new Issue(null, "Retry backoff never resets after a success", "TRIAGED"));
	}

	public List<Issue> findAll() {
		return List.copyOf(issues.values());
	}

	public Optional<Issue> findById(String id) {
		return Optional.ofNullable(issues.get(id));
	}

	public Issue save(Issue issue) {
		String id = issue.id() != null ? issue.id() : "issue-" + sequence.incrementAndGet();
		Issue stored = new Issue(id, issue.title(),
				issue.status() != null ? issue.status() : "OPEN");
		issues.put(id, stored);
		return stored;
	}

	public boolean deleteById(String id) {
		return issues.remove(id) != null;
	}
}
