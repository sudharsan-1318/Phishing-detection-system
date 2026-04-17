package com.sudharsan.scanner.phishing.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.awt.*;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = true)
public record OpenAiResponse(
        List<Choice> choices
) {
    @JsonIgnoreProperties(ignoreUnknown = true)
       public   record Choice(Message message) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
       public  record Message(String role, String content) {}
}