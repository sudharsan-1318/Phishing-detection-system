package com.sudharsan.scanner.phishing.dto;


public record ScanResponse(
        String label,
        double score,
        String reasoning
) {}