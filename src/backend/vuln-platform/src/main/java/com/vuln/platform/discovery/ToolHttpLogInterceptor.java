package com.vuln.platform.discovery;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;

@Component
public class ToolHttpLogInterceptor implements ClientHttpRequestInterceptor {

    private final ToolExchangeLogger logger;

    public ToolHttpLogInterceptor(ToolExchangeLogger logger) {
        this.logger = logger;
    }

    @Override
    public ClientHttpResponse intercept(org.springframework.http.HttpRequest request, byte[] body,
                                        ClientHttpRequestExecution execution) throws IOException {
        long start = System.nanoTime();
        URI uri = request.getURI();
        String method = request.getMethod() == null ? "" : request.getMethod().name();
        HttpHeaders requestHeaders = request.getHeaders();
        try {
            ClientHttpResponse response = execution.execute(request, body);
            InputStream raw = response.getBody();
            byte[] responseBody = raw == null ? new byte[0] : raw.readAllBytes();
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            logger.http(method, uri, requestHeaders, body,
                    response.getStatusCode().value(), response.getHeaders(), responseBody, elapsed, null);
            return new ReplayResponse(response, responseBody);
        } catch (Exception e) {
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            logger.http(method, uri, requestHeaders, body, null, null, null, elapsed,
                    e.getClass().getSimpleName() + ": " + (e.getMessage() == null ? "" : e.getMessage()));
            if (e instanceof IOException io) {
                throw io;
            }
            if (e instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new IOException(e);
        }
    }

    private static final class ReplayResponse implements ClientHttpResponse {
        private final ClientHttpResponse delegate;
        private final byte[] body;

        private ReplayResponse(ClientHttpResponse delegate, byte[] body) {
            this.delegate = delegate;
            this.body = body;
        }

        @Override
        public HttpStatusCode getStatusCode() throws IOException {
            return delegate.getStatusCode();
        }

        @Override
        public String getStatusText() throws IOException {
            return delegate.getStatusText();
        }

        @Override
        public void close() {
            delegate.close();
        }

        @Override
        public InputStream getBody() {
            return new ByteArrayInputStream(body);
        }

        @Override
        public HttpHeaders getHeaders() {
            return delegate.getHeaders();
        }
    }
}
