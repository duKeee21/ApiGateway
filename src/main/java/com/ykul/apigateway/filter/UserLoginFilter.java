package com.ykul.apigateway.filter;

import org.jspecify.annotations.NonNull;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.annotation.Order;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
@Order(-1)
public class UserLoginFilter implements GlobalFilter {

    @SuppressWarnings("NullableProblems")
    @Override
    public Mono<Void> filter(@NonNull ServerWebExchange exchange, GatewayFilterChain chain) {
        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(auth -> auth.getPrincipal() instanceof Jwt)
                .map(Authentication::getPrincipal)
                .cast(Jwt.class)
                .flatMap(jwt -> Mono.justOrEmpty(jwt.getClaimAsString("preferred_username")))
                .filter(login -> !login.isBlank())
                .map(login -> exchange.mutate()
                        .request(r -> r.header("X-User-Login", login))
                        .build())
                .defaultIfEmpty(exchange)
                .flatMap(chain::filter);
    }
}