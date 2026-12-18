package ir.vigoapp.auth.controller;

import ir.vigoapp.auth.dto.ApiResponse;
import ir.vigoapp.auth.dto.ClientInfo;
import ir.vigoapp.auth.dto.invitation.InvitationDtos.*;
import ir.vigoapp.auth.service.AthleteInvitationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping(AthleteInvitationController.PATH)
@RequiredArgsConstructor
public class AthleteInvitationController {
    public static final String PATH = "/api/v1/auth/athlete-invitations/acceptance-sessions";
    private static final String SESSION = "[A-Za-z0-9_-]{43}";
    private final AthleteInvitationService invitations;

    @PostMapping
    public ApiResponse<ChallengeResponse> start(@Valid @RequestBody StartRequest body, HttpServletRequest request) {
        return challenge(invitations.start(body, ClientInfo.from(request)));
    }

    @PostMapping("/{sessionId}/resend-otp")
    public ApiResponse<ChallengeResponse> resend(@PathVariable @Pattern(regexp = SESSION) String sessionId,
                                                 HttpServletRequest request) {
        return challenge(invitations.resend(sessionId, ClientInfo.from(request)));
    }

    @PostMapping("/{sessionId}/verify-otp")
    public ApiResponse<VerifyResponse> verify(@PathVariable @Pattern(regexp = SESSION) String sessionId,
                                              @Valid @RequestBody VerifyRequest body, HttpServletRequest request) {
        return ApiResponse.success("Email verified.", "ایمیل تأیید شد.",
                invitations.verify(sessionId, body.otp(), ClientInfo.from(request)));
    }

    @PostMapping("/{sessionId}/complete-registration")
    public ResponseEntity<ApiResponse<CompleteResponse>> complete(
            @PathVariable @Pattern(regexp = SESSION) String sessionId,
            @Valid @RequestBody CompleteRequest body, HttpServletRequest request) {
        var result = invitations.complete(sessionId, body, ClientInfo.from(request));
        return ResponseEntity.status(result.accountCreated() ? HttpStatus.CREATED : HttpStatus.OK)
                .body(ApiResponse.success("Invitation accepted.", "دعوت‌نامه پذیرفته شد.",
                        new CompleteResponse(result.athleteId(), result.userId(), "CONNECTED", "ACCEPTED")));
    }

    private ApiResponse<ChallengeResponse> challenge(ChallengeResponse response) {
        return ApiResponse.success("Verification code requested.", "کد تأیید درخواست شد.", response);
    }
}
