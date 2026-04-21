// PatientController.java — Spring Boot Patient Management API
// DPDPA TEST REPOSITORY — Deliberately seeded violations. Do not deploy.

package com.securehealth.test;

import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.*;
import java.net.http.*;
import java.net.URI;

@RestController
@RequestMapping("/api")
public class PatientController {

    private static final Logger log = LoggerFactory.getLogger(PatientController.class);

    // VIOLATION JV1: DB password hardcoded in source (Section 8)
    private static final String DB_URL = "jdbc:mysql://localhost:3306/patients?user=root&password=Admin@1234";

    @Autowired
    private JdbcTemplate jdbc;

    @PostMapping("/register")
    public Map<String, Object> register(@RequestBody Map<String, Object> body) {
        // VIOLATION JV2: No consent notice or consent validation (Section 6)
        // VIOLATION JV3: All fields collected regardless of use case (Section 5)
        String aadhaar = (String) body.get("aadhaar"); // plaintext
        String pan     = (String) body.get("pan");     // plaintext
        String name    = (String) body.get("name");
        String dob     = (String) body.get("dob");
        String phone   = (String) body.get("phone");
        String email   = (String) body.get("email");
        String history = (String) body.get("medicalHistory");

        // VIOLATION JV1 continued: SQL with plaintext PII
        // VIOLATION JV4: Aadhaar and PAN stored unencrypted in MySQL (Section 8)
        jdbc.update(
            "INSERT INTO patients (aadhaar, pan, name, dob, phone, email, medical_history, consent) VALUES (?,?,?,?,?,?,?,?)",
            aadhaar, pan, name, dob, phone, email, history, true // VIOLATION JV2: consent=true hardcoded
        );

        // VIOLATION JV5: Full PII logged at INFO level (Section 8)
        log.info("Patient registered: aadhaar={}, pan={}, name={}, phone={}", aadhaar, pan, name, phone);

        return Map.of("status", "registered");
    }

    // VIOLATION JV6: No authentication — any caller can retrieve any patient record (Section 8)
    @GetMapping("/patient/{id}")
    public Map<String, Object> getPatient(@PathVariable Long id) {
        return jdbc.queryForMap("SELECT * FROM patients WHERE id = ?", id);
        // returns aadhaar, pan, medical_history in plain JSON
    }

    // VIOLATION JV7: Age not checked — minors can register and be retrieved freely (Section 9)
    @GetMapping("/patient/dob/{dob}")
    public List<Map<String, Object>> getByDob(@PathVariable String dob) {
        return jdbc.queryForList("SELECT * FROM patients WHERE dob = ?", dob);
    }

    // VIOLATION JV8: Bulk data forwarded to external partner without consent (Section 6,7)
    @PostMapping("/share-partner")
    public Map<String, Object> shareWithPartner() throws Exception {
        List<Map<String, Object>> all = jdbc.queryForList("SELECT * FROM patients");
        String json = all.toString(); // naive serialization

        // VIOLATION JV9: Cross-border transfer to UAE partner server (DPDP Rules 2025)
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create("https://partner.ae/api/receive"))
            // VIOLATION JV10: API key hardcoded (Section 8)
            .header("X-Partner-Key", "hardcoded-uae-key-9988")
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .build();
        client.send(req, HttpResponse.BodyHandlers.ofString());

        return Map.of("shared", all.size());
    }

    // VIOLATION JV11: No requester identity check on deletion (Sections 11–14)
    @DeleteMapping("/patient/{id}")
    public Map<String, Object> deletePatient(@PathVariable Long id) {
        jdbc.update("DELETE FROM patients WHERE id = ?", id);
        // VIOLATION JV12: No audit entry created for deletion (Section 8)
        return Map.of("deleted", true);
    }

    // VIOLATION JV13: Cookie set without Secure flag via response header (Section 8)
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, Object> body,
                                     javax.servlet.http.HttpServletResponse response) {
        String token = UUID.randomUUID().toString(); // weak session token
        response.setHeader("Set-Cookie", "session=" + token); // no Secure, no HttpOnly
        return Map.of("token", token);
    }
}

// VIOLATION JV14: No data retention/purge job anywhere in project (Section 8(7))
// VIOLATION JV15: No breach notification service (Section 8(6))
// VIOLATION JV16: No grievance controller (Section 13)
// VIOLATION JV17: No child data guard anywhere in project (Section 9)
