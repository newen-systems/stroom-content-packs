<?xml version="1.0" encoding="UTF-8"?>
<!--
  Normalising XSLT for Fluent-Bit-shipped Windows Security events:
  XSL/json -> event-logging:3.

  Consumed by: the xsltFilter element of the WINDOWS-SECURITY-EVENTS pipeline
  (source_format: json), built by the stroom_content role.

  Field mapping proven with synthetic winevt-shaped records (2026-08-04).
  No live Windows producer exists in inventory yet; re-verify keys when one does.

  Input:  the XML representation of JSON that Stroom's JSONParser emits, in the
          http://www.w3.org/2013/XSL/json namespace — a root <map> holding one
          child <map> per JSON Line, carrying the Fluent Bit enrichment
          envelope (timestamp host host_ip environment tenant zone
          operating_system source_type source_path message) plus the native
          Windows Event Log record fields alongside it.

          Both winevtlog and winlog key spellings are read, because the two
          Fluent Bit inputs name the same field differently:
            EventID       | event_id
            Channel       | channel
            ProviderName  | SourceName
            EventRecordID | RecordNumber
            Computer      | ComputerName
            UserID        | Sid
            Level | Task  | Category

  Output: event-logging:3 v3.4.2. Logon/logoff/credential event IDs normalise
          to <Authenticate>; 4688 process creation to <Process Action=Execute>;
          everything else to <Unknown> with the record's fields preserved as
          Data, so nothing is lost to an unmapped ID.

  House Data/@Name taxonomy (frozen): files/windows/TAXONOMY.md
    ParentProcessId, ParentCommand, ProcessStartTime, LogonId, …

  Stroom runs Saxon (XSLT 2.0).
-->
<xsl:stylesheet
    version="2.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns="event-logging:3"
    xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:stroom="stroom"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xpath-default-namespace="http://www.w3.org/2013/XSL/json"
    exclude-result-prefixes="xs stroom">

  <xsl:variable name="ipv4" as="xs:string"
                select="'^(25[0-5]|2[0-4]\d|[01]?\d?\d)(\.(25[0-5]|2[0-4]\d|[01]?\d?\d)){3}$'"/>

  <!-- Security event IDs that map onto the Authenticate detail. Successful and
       failed logon share a mapping and differ only in Outcome/Success. -->
  <xsl:variable name="logonIds" as="xs:string*" select="('4624', '4625', '4648', '4768', '4771')"/>
  <xsl:variable name="logoffIds" as="xs:string*" select="('4634', '4647')"/>
  <xsl:variable name="failedIds" as="xs:string*" select="('4625', '4771')"/>
  <xsl:variable name="lockIds" as="xs:string*" select="('4800')"/>
  <xsl:variable name="unlockIds" as="xs:string*" select="('4801')"/>
  <xsl:variable name="passwordIds" as="xs:string*" select="('4723', '4724')"/>
  <!-- Process creation (Detailed Tracking). -->
  <xsl:variable name="processCreateIds" as="xs:string*" select="('4688')"/>

  <!-- Windows LogonType numbers, in the schema's enumeration vocabulary. -->
  <xsl:variable name="logonTypes" as="xs:string*"
                select="('0', 'Other', '2', 'Interactive', '3', 'Network', '4', 'Batch',
                         '5', 'Service', '7', 'Unlock', '8', 'NetworkCleartext',
                         '9', 'NewCredentials', '10', 'RemoteInteractive',
                         '11', 'CachedInteractive', '12', 'CachedRemoteInteractive',
                         '13', 'CachedUnlock')"/>

  <xsl:template match="/map">
    <Events
        xsi:schemaLocation="event-logging:3 file://event-logging-v3.4.2.xsd"
        Version="3.4.2">
      <xsl:apply-templates select="if (map) then map else ." mode="record"/>
    </Events>
  </xsl:template>

  <!-- The mode keeps the unbatched fallback (apply-templates on the root map
       itself) from re-entering the root template. -->
  <xsl:template match="map" mode="record">
    <xsl:variable name="eventId" select="normalize-space((*[@key='EventID'], *[@key='event_id'])[1])"/>
    <xsl:variable name="host"
                  select="normalize-space((*[@key='host'], *[@key='Computer'], *[@key='ComputerName'])[1])"/>
    <xsl:variable name="ip" select="normalize-space(*[@key='host_ip'])"/>
    <xsl:variable name="message" select="string((*[@key='message'], *[@key='Message'])[1])"/>
    <xsl:variable name="channel"
                  select="normalize-space((*[@key='Channel'], *[@key='channel'])[1])"/>
    <xsl:variable name="provider"
                  select="normalize-space((*[@key='ProviderName'], *[@key='SourceName'])[1])"/>
    <!-- SIEM join keys (emitted as Event/Data; index XSLT flattens them). -->
    <xsl:variable name="winUser"
                  select="normalize-space((*[@key='TargetUserName'], *[@key='UserID'], *[@key='Sid'])[1])"/>
    <xsl:variable name="winSubject"
                  select="normalize-space((*[@key='SubjectUserName'], *[@key='SubjectUserSid'])[1])"/>
    <xsl:variable name="winSession"
                  select="normalize-space((*[@key='TargetLogonId'], *[@key='LogonId'],
                                           *[@key='SubjectLogonId'])[1])"/>
    <!-- 4688: NewProcessId is the child; ProcessId is the creator (parent).
         Other events: ProcessId alone. Prefer NewProcessId when present. -->
    <xsl:variable name="winPid"
                  select="normalize-space((*[@key='NewProcessId'], *[@key='ProcessId'],
                                           *[@key='ProcessID'])[1])"/>
    <xsl:variable name="winParentPid"
                  select="normalize-space((*[@key='ProcessId'], *[@key='ParentProcessId'],
                                           *[@key='CreatorProcessId'])[1])"/>
    <xsl:variable name="winParentCmd"
                  select="normalize-space((*[@key='ParentProcessName'],
                                           *[@key='CreatorProcessName'],
                                           *[@key='ParentImage'])[1])"/>
    <xsl:variable name="winCmdLine"
                  select="normalize-space((*[@key='CommandLine'], *[@key='NewProcessName'],
                                           *[@key='ProcessName'], *[@key='Image'])[1])"/>
    <xsl:variable name="winNewProcessName"
                  select="normalize-space((*[@key='NewProcessName'], *[@key='ProcessName'],
                                           *[@key='Image'])[1])"/>
    <xsl:variable name="winSrcIp"
                  select="normalize-space((*[@key='IpAddress'], *[@key='SourceAddress'])[1])"/>
    <!-- SubjectLogonId is the join key for 4688; TargetLogonId for 4624 family. -->
    <xsl:variable name="winLogonId"
                  select="normalize-space((*[@key='SubjectLogonId'], *[@key='TargetLogonId'],
                                           *[@key='LogonId'])[1])"/>

    <Event>
      <EventTime>
        <TimeCreated>
          <xsl:call-template name="event-time">
            <xsl:with-param name="value" select="normalize-space(*[@key='timestamp'])"/>
          </xsl:call-template>
        </TimeCreated>
      </EventTime>

      <EventSource>
        <System>
          <!-- Name and Environment are both mandatory in the schema. -->
          <Name>
            <xsl:value-of select="(stroom:meta('System')[. != ''], $host[. != ''], 'unknown')[1]"/>
          </Name>
          <Environment>
            <xsl:value-of select="(normalize-space(*[@key='environment'])[. != ''],
                                   stroom:meta('Environment')[. != ''], 'unknown')[1]"/>
          </Environment>
        </System>
        <Generator>
          <xsl:value-of select="($provider[. != ''], $channel[. != ''], 'windows-event-log')[1]"/>
        </Generator>
        <Device>
          <xsl:if test="$host != ''">
            <HostName><xsl:value-of select="$host"/></HostName>
          </xsl:if>
          <xsl:if test="matches($ip, $ipv4)">
            <IPAddress><xsl:value-of select="$ip"/></IPAddress>
          </xsl:if>
        </Device>
      </EventSource>

      <EventDetail>
        <!-- TypeId is the routing key an analyst filters on, so it carries the
             Windows event ID rather than a generic label. -->
        <TypeId><xsl:value-of select="concat('WindowsSecurity-', ($eventId[. != ''], 'Unknown')[1])"/></TypeId>
        <xsl:if test="$message != ''">
          <Description><xsl:value-of select="$message"/></Description>
        </xsl:if>
        <xsl:choose>
          <xsl:when test="$eventId = ($logonIds, $logoffIds, $lockIds, $unlockIds, $passwordIds)">
            <Authenticate>
              <Action>
                <xsl:call-template name="authenticate-action">
                  <xsl:with-param name="eventId" select="$eventId"/>
                </xsl:call-template>
              </Action>
              <xsl:variable name="logonType"
                            select="normalize-space((*[@key='LogonType'], *[@key='logon_type'])[1])"/>
              <xsl:if test="$logonType != '' and index-of($logonTypes, $logonType)">
                <LogonType>
                  <xsl:value-of select="$logonTypes[index-of($logonTypes, $logonType)[1] + 1]"/>
                </LogonType>
              </xsl:if>
              <User>
                <xsl:variable name="user"
                              select="normalize-space((*[@key='TargetUserName'], *[@key='UserID'], *[@key='Sid'])[1])"/>
                <Id><xsl:value-of select="($user[. != ''], 'unknown')[1]"/></Id>
                <xsl:variable name="domain" select="normalize-space(*[@key='TargetDomainName'])"/>
                <xsl:if test="$domain != ''">
                  <Domain><xsl:value-of select="$domain"/></Domain>
                </xsl:if>
              </User>
              <Outcome>
                <Success><xsl:value-of select="not($eventId = $failedIds)"/></Success>
              </Outcome>
            </Authenticate>
          </xsl:when>
          <xsl:when test="$eventId = $processCreateIds">
            <!-- 4688 → Process Execute. Command + Arguments split from CommandLine
                 when present; otherwise NewProcessName alone. -->
            <Process>
              <Action>Execute</Action>
              <Type>Application</Type>
              <xsl:call-template name="process-command">
                <xsl:with-param name="cmdLine" select="$winCmdLine"/>
                <xsl:with-param name="image" select="$winNewProcessName"/>
              </xsl:call-template>
            </Process>
          </xsl:when>
          <xsl:otherwise>
            <Unknown>
              <xsl:call-template name="named-data">
                <xsl:with-param name="name" select="'Level'"/>
                <xsl:with-param name="value" select="normalize-space(*[@key='Level'])"/>
              </xsl:call-template>
              <xsl:call-template name="named-data">
                <xsl:with-param name="name" select="'Task'"/>
                <xsl:with-param name="value"
                                select="normalize-space((*[@key='Task'], *[@key='Category'])[1])"/>
              </xsl:call-template>
            </Unknown>
          </xsl:otherwise>
        </xsl:choose>
      </EventDetail>

      <!-- Record provenance: which log, which provider, which record. -->
      <Data Name="Feed" Value="{stroom:feed-name()}"/>
      <!-- WindowsEventId, not EventID: Stroom reserves EventId for an event's
           ordinal within its stream, and index field names are compared
           case-insensitively in the index_field table, so the two collide on a
           unique key. The Windows input keys above are untouched — this is the
           name the field carries inside Stroom. -->
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'WindowsEventId'"/>
        <xsl:with-param name="value" select="$eventId"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Channel'"/>
        <xsl:with-param name="value" select="$channel"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Provider'"/>
        <xsl:with-param name="value" select="$provider"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'RecordNumber'"/>
        <xsl:with-param name="value"
                        select="normalize-space((*[@key='EventRecordID'], *[@key='RecordNumber'])[1])"/>
      </xsl:call-template>
      <!-- SIEM attribution join keys (index XSLT emits UserName/SessionKey/…). -->
      <xsl:if test="$winUser != ''">
        <Data Name="UserName" Value="{$winUser}"/>
        <Data Name="UserId" Value="{$winUser}"/>
      </xsl:if>
      <!-- SubjectUserName is the Windows *initiator* (often SYSTEM), not the
           acted-upon target — emit InitiatorUser so index XSLT does not map
           it onto TargetUser. -->
      <xsl:if test="$winSubject != '' and $winSubject != '-' and $winSubject != $winUser">
        <Data Name="InitiatorUser" Value="{$winSubject}"/>
      </xsl:if>
      <xsl:variable name="logonType"
                    select="normalize-space((*[@key='LogonType'], *[@key='logon_type'])[1])"/>
      <xsl:if test="$logonType != ''">
        <Data Name="LogonType" Value="{$logonType}"/>
      </xsl:if>
      <xsl:if test="$winSession != '' and $winSession != '0x0' and $winSession != '0x0000000000000000'">
        <Data Name="SessionId" Value="{$winSession}"/>
      </xsl:if>
      <!-- Canonical LogonId (TAXONOMY); same LUID as SessionId when present. -->
      <xsl:if test="$winLogonId != '' and $winLogonId != '0x0' and $winLogonId != '0x0000000000000000'">
        <Data Name="LogonId" Value="{$winLogonId}"/>
      </xsl:if>
      <xsl:if test="$winPid != '' and $winPid != '0x0' and $winPid != '0'">
        <xsl:variable name="pidDec">
          <xsl:call-template name="pid-decimal">
            <xsl:with-param name="value" select="$winPid"/>
          </xsl:call-template>
        </xsl:variable>
        <Data Name="ProcessId" Value="{$pidDec}"/>
        <Data Name="pid" Value="{$pidDec}"/>
      </xsl:if>
      <!-- 4688 house bags (TAXONOMY §1). Parent fields are Win10/2016+ only. -->
      <xsl:if test="$eventId = $processCreateIds">
        <xsl:variable name="childRaw" select="normalize-space(*[@key='NewProcessId'])"/>
        <xsl:variable name="parentRaw"
                      select="normalize-space((*[@key='ProcessId'],
                                               *[@key='ParentProcessId'],
                                               *[@key='CreatorProcessId'])[1])"/>
        <xsl:if test="$childRaw != '' and $parentRaw != '' and $parentRaw != $childRaw
                      and $parentRaw != '0x0' and $parentRaw != '0'">
          <xsl:variable name="parentPidDec">
            <xsl:call-template name="pid-decimal">
              <xsl:with-param name="value" select="$parentRaw"/>
            </xsl:call-template>
          </xsl:variable>
          <xsl:if test="$parentPidDec != '' and $parentPidDec != '0'">
            <Data Name="ParentProcessId" Value="{$parentPidDec}"/>
          </xsl:if>
        </xsl:if>
        <xsl:if test="$winParentCmd != '' and $winParentCmd != '-'">
          <Data Name="ParentCommand">
            <xsl:attribute name="Value">
              <xsl:call-template name="basename">
                <xsl:with-param name="path" select="$winParentCmd"/>
              </xsl:call-template>
            </xsl:attribute>
          </Data>
        </xsl:if>
        <xsl:variable name="startTime">
          <xsl:call-template name="event-time">
            <xsl:with-param name="value" select="normalize-space(*[@key='timestamp'])"/>
          </xsl:call-template>
        </xsl:variable>
        <xsl:if test="$startTime != ''">
          <Data Name="ProcessStartTime" Value="{$startTime}"/>
        </xsl:if>
      </xsl:if>
      <xsl:if test="$winSrcIp != '' and $winSrcIp != '-' and matches($winSrcIp, $ipv4)">
        <Data Name="SrcIp" Value="{$winSrcIp}"/>
      </xsl:if>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Tenant'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='tenant'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Zone'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='zone'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'OperatingSystem'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='operating_system'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'SourceType'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='source_type'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'SourcePath'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='source_path'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'HostIP'"/>
        <xsl:with-param name="value" select="$ip"/>
      </xsl:call-template>
    </Event>
  </xsl:template>

  <xsl:template name="authenticate-action">
    <xsl:param name="eventId"/>
    <xsl:choose>
      <xsl:when test="$eventId = $logoffIds">Logoff</xsl:when>
      <xsl:when test="$eventId = $lockIds">ScreenLock</xsl:when>
      <xsl:when test="$eventId = $unlockIds">ScreenUnlock</xsl:when>
      <xsl:when test="$eventId = $passwordIds">ChangePassword</xsl:when>
      <xsl:when test="$eventId = $logonIds">Logon</xsl:when>
      <xsl:otherwise>Other</xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <!-- Split a Windows command line into Command (token 0) + Arguments (rest).
       Quoted first tokens are unwrapped. Image path alone is used when no
       CommandLine is present. -->
  <xsl:template name="process-command">
    <xsl:param name="cmdLine"/>
    <xsl:param name="image"/>
    <xsl:choose>
      <xsl:when test="$cmdLine != '' and $cmdLine != '-'">
        <xsl:variable name="trimmed" select="normalize-space($cmdLine)"/>
        <xsl:choose>
          <xsl:when test="starts-with($trimmed, '&quot;')">
            <xsl:variable name="endQ" select="string-length(substring-before(substring($trimmed, 2), '&quot;'))"/>
            <xsl:variable name="cmd" select="substring($trimmed, 2, $endQ)"/>
            <xsl:variable name="rest" select="normalize-space(substring($trimmed, $endQ + 3))"/>
            <Command><xsl:value-of select="$cmd"/></Command>
            <xsl:if test="$rest != ''">
              <Arguments><xsl:value-of select="$rest"/></Arguments>
            </xsl:if>
          </xsl:when>
          <xsl:otherwise>
            <xsl:variable name="cmd" select="tokenize($trimmed, '\s+')[1]"/>
            <xsl:variable name="rest"
                          select="normalize-space(substring-after($trimmed, $cmd))"/>
            <Command><xsl:value-of select="$cmd"/></Command>
            <xsl:if test="$rest != ''">
              <Arguments><xsl:value-of select="$rest"/></Arguments>
            </xsl:if>
          </xsl:otherwise>
        </xsl:choose>
      </xsl:when>
      <xsl:when test="$image != '' and $image != '-'">
        <Command><xsl:value-of select="$image"/></Command>
      </xsl:when>
      <xsl:otherwise>
        <Command>unknown</Command>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <!-- Windows PIDs often arrive as hex (0x…). Prefer decimal for join keys. -->
  <xsl:template name="pid-decimal">
    <xsl:param name="value"/>
    <xsl:variable name="v" select="normalize-space($value)"/>
    <xsl:choose>
      <xsl:when test="$v = '' or $v = '-' or $v = '0x0' or $v = '0x0000000000000000' or $v = '0'"/>
      <xsl:when test="matches($v, '^0[xX][0-9A-Fa-f]+$')">
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="upper-case(substring($v, 3))"/>
          <xsl:with-param name="acc" select="0"/>
        </xsl:call-template>
      </xsl:when>
      <xsl:when test="matches($v, '^\d+$')">
        <xsl:value-of select="$v"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="$v"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="hex-to-dec">
    <xsl:param name="hex"/>
    <xsl:param name="acc" select="0"/>
    <xsl:choose>
      <xsl:when test="$hex = ''">
        <xsl:value-of select="$acc"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:variable name="ch" select="substring($hex, 1, 1)"/>
        <xsl:variable name="digits" select="'0123456789ABCDEF'"/>
        <xsl:variable name="n" select="string-length(substring-before($digits, $ch))"/>
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="substring($hex, 2)"/>
          <xsl:with-param name="acc" select="$acc * 16 + $n"/>
        </xsl:call-template>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="basename">
    <xsl:param name="path"/>
    <xsl:variable name="norm" select="translate($path, '\', '/')"/>
    <xsl:value-of select="tokenize($norm, '/')[last()]"/>
  </xsl:template>

  <xsl:template name="named-data">
    <xsl:param name="name"/>
    <xsl:param name="value"/>
    <xsl:if test="$value != ''">
      <Data Name="{$name}" Value="{$value}"/>
    </xsl:if>
  </xsl:template>

  <!-- Canonical Stroom time: yyyy-MM-ddTHH:mm:ss.SSSZ — exactly three fractional
       digits, nothing else validates. Fluent Bit's iso8601 format emits SIX
       (2026-07-25T06:27:38.220915Z), so truncation is the common path here;
       java_sql_timestamp uses a space separator and no zone. -->
  <xsl:template name="event-time">
    <xsl:param name="value"/>
    <xsl:variable name="iso" select="replace($value, '^(\d{4}-\d{2}-\d{2}) ', '$1T')"/>
    <xsl:choose>
      <xsl:when test="matches($iso, '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')">
        <!-- Right-padding a truncated fraction handles every width in one
             pass: 220915 -> 220, 22 -> 220, absent -> 000. -->
        <xsl:variable name="frac"
                      select="replace($iso,
                                      '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.(\d+))?.*$',
                                      '$2')"/>
        <xsl:value-of select="concat(substring($iso, 1, 19), '.',
                                     substring(concat($frac, '000'), 1, 3), 'Z')"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="stroom:current-time()"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

</xsl:stylesheet>
