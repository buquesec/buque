package com.vuln.platform.discovery;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;
import org.springframework.web.util.ContentCachingResponseWrapper;

import com.vuln.platform.service.OpenQueryPaths;

import java.io.IOException;
import java.net.URI;
import java.util.Collections;

/**
 * 外部工具推送到开放接口时，记下进来的请求和平台返回的回应。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class ToolOpenApiLogFilter extends OncePerRequestFilter {

    private final ToolExchangeLogger logger;

    public ToolOpenApiLogFilter(ToolExchangeLogger logger) {
        this.logger = logger;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null || !uri.startsWith("/api/v1/open")) {
            return true;
        }
        // 开放查询不是工具对接报文，不记进对接日志。
        return OpenQueryPaths.isOpenQueryGet(request.getMethod(), uri);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        ContentCachingRequestWrapper req = new ContentCachingRequestWrapper(request);
        ContentCachingResponseWrapper resp = new ContentCachingResponseWrapper(response);
        long start = System.nanoTime();
        String error = null;
        try {
            filterChain.doFilter(req, resp);
        } catch (Exception e) {
            error = e.getClass().getSimpleName() + ": " + (e.getMessage() == null ? "" : e.getMessage());
            throw e;
        } finally {
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            HttpHeaders requestHeaders = new HttpHeaders();
            Collections.list(req.getHeaderNames()).forEach(name -> requestHeaders.addAll(name, Collections.list(req.getHeaders(name))));
            HttpHeaders responseHeaders = new HttpHeaders();
            resp.getHeaderNames().forEach(name -> responseHeaders.addAll(name, new java.util.ArrayList<>(resp.getHeaders(name))));
            String query = req.getQueryString();
            String raw = req.getRequestURL() + (query == null || query.isBlank() ? "" : "?" + query);
            logger.http(req.getMethod(), URI.create(raw), requestHeaders, req.getContentAsByteArray(),
                    resp.getStatus(), responseHeaders, resp.getContentAsByteArray(), elapsed, error);
            resp.copyBodyToResponse();
        }
    }
}
