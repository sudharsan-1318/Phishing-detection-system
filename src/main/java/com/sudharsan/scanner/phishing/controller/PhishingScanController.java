package com.sudharsan.scanner.phishing.controller;

import com.sudharsan.scanner.phishing.dto.ScanRequest;
import com.sudharsan.scanner.phishing.dto.ScanResponse;
import com.sudharsan.scanner.phishing.service.PhishingScannerService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
@CrossOrigin(origins = "*", allowedHeaders = "*", methods = {RequestMethod.POST, RequestMethod.OPTIONS})
public class PhishingScanController {

    private final PhishingScannerService scannerService;

    public PhishingScanController(PhishingScannerService scannerService) {
        this.scannerService = scannerService;
    }

    @PostMapping("/scan")
    public ResponseEntity<ScanResponse> scan(@Valid @RequestBody ScanRequest request) {
        ScanResponse result = scannerService.scan(request.url());
        return ResponseEntity.ok(result);
    }
}