package com.surendra.oidc.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.ldap.core.support.BaseLdapPathContextSource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.ldap.LdapBindAuthenticationManagerFactory;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import org.springframework.security.ldap.userdetails.LdapAuthoritiesPopulator;

/**
 * Authenticates HTTP Basic credentials against the directory by <em>binding</em> as
 * the user — the service never compares password hashes itself, and in production
 * never sees a stored password at all.
 * <p>
 * Note what this does <b>not</b> use: {@code AuthenticationManagerBuilder} and the
 * old {@code http.ldapAuthentication()} DSL. Both are gone in Spring Security 7.
 * {@link LdapBindAuthenticationManagerFactory} is the supported replacement, and it
 * produces a plain {@link AuthenticationManager} bean.
 */
@Configuration(proxyBeanMethods = false)
public class LdapAuthenticationConfig {

	/**
	 * Maps directory groups to Spring Security authorities.
	 * <p>
	 * Upper-casing is switched <b>off</b> deliberately. The default would turn the
	 * group {@code maintainer} into {@code ROLE_MAINTAINER}, while the OIDC
	 * role claim {@code maintainer} added in phase 4 would naturally become
	 * {@code ROLE_maintainer}. Two spellings of the same concept means two
	 * entries in the allow-list forever. Normalising here keeps a single
	 * {@code ROLE_maintainer} for both identity sources.
	 */
	@Bean
	LdapAuthoritiesPopulator ldapAuthoritiesPopulator(BaseLdapPathContextSource contextSource) {
		DefaultLdapAuthoritiesPopulator populator = new DefaultLdapAuthoritiesPopulator(contextSource, "ou=groups");
		populator.setGroupSearchFilter("(uniqueMember={0})");
		populator.setGroupRoleAttribute("cn");
		populator.setRolePrefix("ROLE_");
		populator.setConvertToUpperCase(false);
		return populator;
	}

	@Bean
	AuthenticationManager ldapAuthenticationManager(BaseLdapPathContextSource contextSource,
			LdapAuthoritiesPopulator authoritiesPopulator) {
		LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
		factory.setUserDnPatterns("uid={0},ou=people");
		factory.setLdapAuthoritiesPopulator(authoritiesPopulator);
		return factory.createAuthenticationManager();
	}
}
