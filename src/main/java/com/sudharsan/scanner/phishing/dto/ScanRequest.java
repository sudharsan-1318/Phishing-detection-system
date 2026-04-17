package com.sudharsan.scanner.phishing.dto;

import jakarta.validation.constraints.NotBlank;

public record ScanRequest(
        @NotBlank(message = "URL must not be blank")
        String url
) {}