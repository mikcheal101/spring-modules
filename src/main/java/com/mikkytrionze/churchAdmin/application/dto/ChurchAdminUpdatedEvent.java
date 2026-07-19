package com.mikkytrionze.churchAdmin.application.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder(toBuilder = true)
public class ChurchAdminUpdatedEvent {
    private Long memberId;
    private Long churchId;

    @Builder.Default
    private Boolean activate = false;
}
