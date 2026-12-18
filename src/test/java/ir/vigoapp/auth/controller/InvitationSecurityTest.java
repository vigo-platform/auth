package ir.vigoapp.auth.controller;

import ir.vigoapp.auth.config.ApplicationProperties;
import ir.vigoapp.auth.config.SecurityConfig;
import ir.vigoapp.auth.exception.GlobalExceptionHandler;
import ir.vigoapp.auth.security.handler.CustomAccessDeniedHandler;
import ir.vigoapp.auth.security.handler.CustomAuthEntryPointHandler;
import ir.vigoapp.auth.security.jwt.JwtAuthenticationFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static ir.vigoapp.auth.controller.AthleteInvitationController.PATH;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringJUnitWebConfig(InvitationSecurityTest.WebConfig.class)
class InvitationSecurityTest {
    @TestConfiguration
    @EnableWebMvc
    @Import({SecurityConfig.class, CustomAccessDeniedHandler.class, CustomAuthEntryPointHandler.class,
            JwtAuthenticationFilter.class, GlobalExceptionHandler.class, AuthRequestAdvice.class})
    static class WebConfig {
        @Bean ApplicationProperties properties() { return new ApplicationProperties(); }
        @Bean AthleteInvitationController controller() { return new AthleteInvitationController(null); }
        @Bean JwtDecoder decoder() { return token -> { throw new AssertionError("Unexpected token"); }; }
    }

    @Test
    void onlyFourPostRoutesReachRequestValidationWithoutABearer(@Autowired WebApplicationContext context) throws Exception {
        var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
        for (String suffix : new String[]{"", "/bad/verify-otp", "/bad/resend-otp", "/bad/complete-registration"}) {
            mvc.perform(post(PATH + suffix).contentType("application/json").content("{}")).andExpect(status().isBadRequest());
            mvc.perform(get(PATH + suffix)).andExpect(status().isUnauthorized());
        }
        mvc.perform(post(PATH + "/bad/other")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/logout")).andExpect(status().isUnauthorized());
    }
}
