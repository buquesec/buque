package com.vuln.platform.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Force UTF-8 for JSON request bodies so Chinese fields are not decoded as Latin-1 on Windows.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class JsonUtf8RequestFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        HttpServletRequest wrapped = request;
        String contentType = request.getContentType();
        if (contentType != null && contentType.toLowerCase().contains("application/json")) {
            wrapped = new HttpServletRequestWrapper(request) {
                @Override
                public String getCharacterEncoding() {
                    return StandardCharsets.UTF_8.name();
                }

                @Override
                public String getContentType() {
                    String ct = super.getContentType();
                    if (ct == null) {
                        return "application/json;charset=UTF-8";
                    }
                    if (ct.toLowerCase().contains("charset=")) {
                        return ct.replaceAll("(?i)charset=[^;]+", "charset=UTF-8");
                    }
                    return ct + ";charset=UTF-8";
                }
            };
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        }
        filterChain.doFilter(wrapped, response);
    }
}
