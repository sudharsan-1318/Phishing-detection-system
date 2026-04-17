package com.sudharsan.scanner.phishing.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sudharsan.scanner.phishing.dto.OpenAiResponse;
import com.sudharsan.scanner.phishing.dto.ScanResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.util.List;
import java.util.Map;

@Service
public class PhishingScannerService {

    private static final Logger log = LoggerFactory.getLogger(PhishingScannerService.class);

    private static final String OPENAI_API_URL = "https://api.groq.com/openai/v1/chat/completions";

    private static final String SYSTEM_PROMPT = """
            You are a cybersecurity expert specializing in phishing URL detection.
            
            When given a URL, analyze it for phishing indicators including but not limited to:
            - Domain spoofing or typosquatting (e.g. paypa1.com, secure-bank-login.com)
            - Excessive subdomains or suspicious TLDs
            - URL shorteners masking the real destination
            - Mismatched brand names in paths or subdomains
            - Unusual ports or protocols
            - IP addresses used instead of domain names
            - Keywords associated with credential harvesting (login, verify, update, secure, account)
            - Encoded or obfuscated characters
            
            Respond ONLY with a valid JSON object — no markdown, no explanation outside the JSON.
            The JSON must have exactly these fields:
            {
              "label": "<SAFE | SUSPICIOUS | PHISHING>",
              "score": <float between 0.0 and 1.0 where 1.0 means certainly phishing>,
              "reasoning": "<one or two sentence explanation>"
            }
            """;

    @Value("${openai.api.key}")
    private String openAiApiKey;

    @Value("${openai.model:gpt-4o-mini}")
    private String model;

    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    public PhishingScannerService(RestTemplate restTemplate, ObjectMapper objectMapper) {
        this.restTemplate = restTemplate;
        this.objectMapper = objectMapper;
    }

    public ScanResponse scan(String url) {
        log.info("Using API key starting with: {}",
                openAiApiKey != null ? openAiApiKey.substring(0, 10) : "NULL");
        String rawJson = callOpenAi(url);
        return parseResponse(rawJson);
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private String callOpenAi(String url) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(openAiApiKey);

        Map<String, Object> body = Map.of(
                "model", model,
                "temperature", 0.2,
                "messages", List.of(
                        Map.of("role", "system", "content", SYSTEM_PROMPT),
                        Map.of("role", "user",   "content", "Analyze this URL: " + url)
                )
        );

        HttpEntity<Map<String, Object>> request = new HttpEntity<>(body, headers);

        ResponseEntity<OpenAiResponse> response = restTemplate.exchange(
                OPENAI_API_URL,
                HttpMethod.POST,
                request,
                OpenAiResponse.class
        );

        if (response.getBody() == null
                || response.getBody().choices() == null
                || response.getBody().choices().isEmpty()) {
            throw new IllegalStateException("Empty response from OpenAI");
        }

        return response.getBody().choices().get(0).message().content();
    }

    private ScanResponse parseResponse(String content) {
        // Strip optional markdown fences that the model might emit despite instructions
        String cleaned = content
                .replaceAll("(?s)```json\\s*", "")
                .replaceAll("```", "")
                .trim();

        try {
            return objectMapper.readValue(cleaned, ScanResponse.class);
        } catch (Exception e) {
            log.error("Failed to parse OpenAI response as ScanResponse: {}", cleaned, e);
            throw new IllegalStateException("Could not parse phishing analysis result", e);
        }
    }
}