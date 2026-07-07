-- Athena table over the CloudTrail S3 archive.
-- Apply once after `terraform apply`. Replace <CLOUDTRAIL_BUCKET> and <ACCOUNT_ID> with the
-- values from `terraform output`, or let tooling render them.
--
--   aws athena start-query-execution \
--     --query-string "$(cat hunts/00-create-table.sql)" \
--     --work-group detlab-hunting \
--     --query-execution-context Database=detlab_hunting
--
-- Uses the AWS-provided CloudTrail SerDe so nested structs (userIdentity, requestParameters)
-- are queryable directly.

CREATE EXTERNAL TABLE IF NOT EXISTS cloudtrail_logs (
    eventversion        STRING,
    useridentity        STRUCT<
                            type: STRING,
                            principalid: STRING,
                            arn: STRING,
                            accountid: STRING,
                            invokedby: STRING,
                            accesskeyid: STRING,
                            username: STRING,
                            sessioncontext: STRUCT<
                                attributes: STRUCT<
                                    mfaauthenticated: STRING,
                                    creationdate: STRING>,
                                sessionissuer: STRUCT<
                                    type: STRING,
                                    principalid: STRING,
                                    arn: STRING,
                                    accountid: STRING,
                                    username: STRING>>>,
    eventtime           STRING,
    eventsource         STRING,
    eventname           STRING,
    awsregion           STRING,
    sourceipaddress     STRING,
    useragent           STRING,
    errorcode           STRING,
    errormessage        STRING,
    requestparameters   STRING,
    responseelements    STRING,
    additionaleventdata STRING,
    requestid           STRING,
    eventid             STRING,
    resources           ARRAY<STRUCT<
                            arn: STRING,
                            accountid: STRING,
                            type: STRING>>,
    eventtype           STRING,
    apiversion          STRING,
    readonly            STRING,
    recipientaccountid  STRING,
    sharedeventid       STRING,
    vpcendpointid       STRING
)
ROW FORMAT SERDE 'com.amazon.emr.hive.serde.CloudTrailSerde'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://<CLOUDTRAIL_BUCKET>/AWSLogs/<ACCOUNT_ID>/CloudTrail/';
