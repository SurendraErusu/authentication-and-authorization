package com.surendra.oidc.web;

import java.util.List;

import com.surendra.oidc.domain.Issue;
import com.surendra.oidc.domain.IssueStore;
import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reads are public; writes go through {@code AppAuthorizationManager}.
 * <p>
 * Nothing here is aware of <em>how</em> the caller authenticated. That is the
 * entire point: Basic/LDAP today, OIDC bearer tokens in phase 4, browser login
 * in phase 5 — this class never changes.
 */
@RestController
@RequestMapping("/api/v1/issues")
public class IssueController {

	private final IssueStore store;

	public IssueController(IssueStore store) {
		this.store = store;
	}

	@GetMapping
	public List<Issue> list() {
		return store.findAll();
	}

	@GetMapping("/{id}")
	public ResponseEntity<Issue> get(@PathVariable String id) {
		return store.findById(id).map(ResponseEntity::ok).orElseGet(() -> ResponseEntity.notFound().build());
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	public Issue create(@Valid @RequestBody Issue issue) {
		return store.save(issue);
	}

	@DeleteMapping("/{id}")
	public ResponseEntity<Void> delete(@PathVariable String id) {
		return store.deleteById(id) ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
	}
}
