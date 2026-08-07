package com.surendra.oidc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class OidcDeepDiveApplication {

	public static void main(String[] args) {
		SpringApplication.run(OidcDeepDiveApplication.class, args);
	}
}
